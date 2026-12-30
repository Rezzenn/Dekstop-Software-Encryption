use std::fs::{self, File};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::format::{
    parse_chunk_header, read_full, validate_min_file_size, VaultHeader, BASE_NONCE_LEN,
    CHUNK_HEADER_LEN, CHUNK_SIZE, HEADER_LEN, MAX_CHUNK_FRAME_LEN, SALT_LEN,
};

const PROGRESS_MIN_INTERVAL: Duration = Duration::from_millis(50);

struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn create_file(path: PathBuf) -> Result<(Self, File), VaultError> {
        let file = File::create(&path)?;
        Ok((Self { path, active: true }, file))
    }

    fn commit(mut self, final_path: &Path) -> Result<(), VaultError> {
        fs::rename(&self.path, final_path)?;
        self.active = false;
        Ok(())
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn derive_key(password: &[u8], salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = Params::new(65536, 3, 1, Some(32))
        .map_err(|e| VaultError::CryptoError(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password, salt, &mut key[..])
        .map_err(|e| VaultError::CryptoError(e.to_string()))?;
    Ok(key)
}

fn validate_paths(input_path: &Path, output_path: &Path) -> Result<(), VaultError> {
    if !input_path.is_file() {
        return Err(VaultError::InvalidInput(
            "File sumber tidak ditemukan atau berupa folder".to_string(),
        ));
    }
    if output_path.is_dir() {
        return Err(VaultError::InvalidInput(
            "Lokasi tujuan harus berupa nama file, bukan folder".to_string(),
        ));
    }

    let input_canon = fs::canonicalize(input_path)?;
    if let Ok(output_canon) = fs::canonicalize(output_path) {
        if input_canon == output_canon {
            return Err(VaultError::InvalidInput(
                "File sumber dan file tujuan tidak boleh sama".to_string(),
            ));
        }
    }
    Ok(())
}

fn temp_path_for(output_path: &Path) -> PathBuf {
    let mut temp = output_path.as_os_str().to_os_string();
    temp.push(".vaulttmp");
    PathBuf::from(temp)
}

fn report_progress(
    processed: u64,
    total_size: u64,
    last_pct: &mut Option<u8>,
    last_emit: &mut Option<Instant>,
    on_progress: &mut impl FnMut(u8),
) {
    let pct = if total_size == 0 {
        100
    } else {
        (processed.saturating_mul(100) / total_size).min(100) as u8
    };

    if *last_pct == Some(pct) {
        return;
    }

    let now = Instant::now();
    let is_edge = pct == 0 || pct == 100;
    let enough_time_passed = match *last_emit {
        Some(prev) => now.duration_since(prev) >= PROGRESS_MIN_INTERVAL,
        None => true,
    };

    if is_edge || enough_time_passed {
        *last_pct = Some(pct);
        *last_emit = Some(now);
        on_progress(pct);
    }
}

pub fn encrypt_file<F>(
    input_path: &Path,
    output_path: &Path,
    password: &[u8],
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<(), VaultError>
where
    F: FnMut(u8),
{
    if password.is_empty() {
        return Err(VaultError::InvalidInput(
            "Kata sandi tidak boleh kosong".to_string(),
        ));
    }
    validate_paths(input_path, output_path)?;

    let temp_path = temp_path_for(output_path);
    let temp_guard = encrypt_inner(input_path, temp_path, password, cancel, &mut on_progress)?;
    temp_guard.commit(output_path)?;
    Ok(())
}

fn encrypt_inner(
    input_path: &Path,
    temp_path: PathBuf,
    password: &[u8],
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(u8),
) -> Result<TempFileGuard, VaultError> {
    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let mut input_file = File::open(input_path)?;
    let total_size = input_file.metadata()?.len();

    let mut salt = [0u8; SALT_LEN];
    let mut base_nonce = [0u8; BASE_NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut base_nonce);

    let key = derive_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| VaultError::CryptoError("Panjang kunci tidak sesuai".to_string()))?;

    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    // Dibuat setelah validasi dan derivasi kunci agar tidak meninggalkan file 0 byte jika dibatalkan lebih awal.
    let (temp_guard, mut output_file) = TempFileGuard::create_file(temp_path)?;

    let header = VaultHeader { salt, base_nonce };
    header.write_to(&mut output_file)?;

    // Membaca langsung ke Zeroizing buffer tanpa BufReader agar tidak ada sisa plaintext di memori internal std.
    let mut current = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut next = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut frame_buf = Vec::with_capacity(CHUNK_HEADER_LEN + MAX_CHUNK_FRAME_LEN);

    let mut curr_len = read_full(&mut input_file, current.as_mut_slice())?;
    let mut chunk_index: u64 = 0;
    let mut processed: u64 = 0;
    let mut last_pct: Option<u8> = None;
    let mut last_emit: Option<Instant> = None;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(VaultError::Cancelled);
        }

        let next_len = read_full(&mut input_file, next.as_mut_slice())?;
        let is_last = next_len == 0;

        let nonce_bytes = header.build_nonce(chunk_index);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let aad = header.build_aad(chunk_index, is_last);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &current[..curr_len],
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::CryptoError("Gagal mengenkripsi potongan data".to_string()))?;

        let cipher_len = u32::try_from(ciphertext.len())
            .map_err(|_| VaultError::CryptoError("Ukuran potongan melebihi batas".to_string()))?;

        frame_buf.clear();
        frame_buf.push(if is_last { 1 } else { 0 });
        frame_buf.extend_from_slice(&cipher_len.to_le_bytes());
        frame_buf.extend_from_slice(&ciphertext);
        output_file.write_all(&frame_buf)?;

        processed = processed.saturating_add(curr_len as u64);
        report_progress(processed, total_size, &mut last_pct, &mut last_emit, on_progress);

        if is_last {
            break;
        }

        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| VaultError::CryptoError("Jumlah potongan melebihi batas".to_string()))?;

        std::mem::swap(&mut current, &mut next);
        curr_len = next_len;
    }

    output_file.flush()?;
    output_file.sync_all()?;
    drop(output_file);
    Ok(temp_guard)
}

pub fn decrypt_file<F>(
    input_path: &Path,
    output_path: &Path,
    password: &[u8],
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<(), VaultError>
where
    F: FnMut(u8),
{
    if password.is_empty() {
        return Err(VaultError::InvalidInput(
            "Kata sandi tidak boleh kosong".to_string(),
        ));
    }
    validate_paths(input_path, output_path)?;

    let temp_path = temp_path_for(output_path);
    let temp_guard = decrypt_inner(input_path, temp_path, password, cancel, &mut on_progress)?;
    temp_guard.commit(output_path)?;
    Ok(())
}

fn decrypt_inner(
    input_path: &Path,
    temp_path: PathBuf,
    password: &[u8],
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(u8),
) -> Result<TempFileGuard, VaultError> {
    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let input_file = File::open(input_path)?;
    let total_size = input_file.metadata()?.len();
    // BufReader di sisi dekripsi aman dipakai karena hanya membaca ciphertext.
    let mut reader = BufReader::with_capacity(MAX_CHUNK_FRAME_LEN, input_file);

    let header = VaultHeader::read_from(&mut reader)?;
    validate_min_file_size(total_size)?;

    let key = derive_key(password, &header.salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| VaultError::CryptoError("Panjang kunci tidak sesuai".to_string()))?;

    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let (temp_guard, mut output_file) = TempFileGuard::create_file(temp_path)?;

    let mut chunk_header = [0u8; CHUNK_HEADER_LEN];
    let mut cipher_buf = vec![0u8; MAX_CHUNK_FRAME_LEN];
    let mut chunk_index: u64 = 0;
    let mut bytes_read: u64 = HEADER_LEN as u64;
    let mut last_pct: Option<u8> = None;
    let mut last_emit: Option<Instant> = None;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(VaultError::Cancelled);
        }

        if read_full(&mut reader, &mut chunk_header)? != CHUNK_HEADER_LEN {
            return Err(VaultError::InvalidFormat(
                "Potongan data tidak lengkap (header potongan terpotong)".to_string(),
            ));
        }

        let (is_last, cipher_len) = parse_chunk_header(&chunk_header)?;

        if read_full(&mut reader, &mut cipher_buf[..cipher_len])? != cipher_len {
            return Err(VaultError::InvalidFormat(
                "Isi potongan file terpotong sebelum selesai".to_string(),
            ));
        }

        let nonce_bytes = header.build_nonce(chunk_index);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let aad = header.build_aad(chunk_index, is_last);

        // Dibungkus Zeroizing agar isi plaintext tetap ditimpa nol walau write_all gagal.
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &cipher_buf[..cipher_len],
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::WrongPasswordOrCorrupted)?,
        );

        // Menulis langsung tanpa BufWriter agar tidak meninggalkan sisa plaintext di buffer internal std.
        output_file.write_all(plaintext.as_slice())?;

        bytes_read = bytes_read.saturating_add(CHUNK_HEADER_LEN as u64 + cipher_len as u64);
        report_progress(bytes_read, total_size, &mut last_pct, &mut last_emit, on_progress);

        if is_last {
            break;
        }

        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| VaultError::CryptoError("Jumlah potongan melebihi batas".to_string()))?;
    }

    let mut trailing = [0u8; 1];
    if read_full(&mut reader, &mut trailing)? != 0 {
        return Err(VaultError::InvalidFormat(
            "Ditemukan data tambahan di luar akhir brankas".to_string(),
        ));
    }

    output_file.flush()?;
    output_file.sync_all()?;
    drop(output_file);
    Ok(temp_guard)
}