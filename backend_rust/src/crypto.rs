use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

use crate::error::VaultError;
use crate::format::{read_full, VaultHeader, BASE_NONCE_LEN, CHUNK_SIZE, SALT_LEN, TAG_LEN};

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
    on_progress: &mut impl FnMut(u8),
) {
    let pct = if total_size == 0 {
        100
    } else {
        (processed.saturating_mul(100) / total_size).min(100) as u8
    };
    if *last_pct != Some(pct) {
        *last_pct = Some(pct);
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
    let result = encrypt_inner(input_path, &temp_path, password, cancel, &mut on_progress);

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
        return result;
    }

    if let Err(err) = fs::rename(&temp_path, output_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(VaultError::Io(err));
    }
    Ok(())
}

fn encrypt_inner(
    input_path: &Path,
    temp_path: &Path,
    password: &[u8],
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(u8),
) -> Result<(), VaultError> {
    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let input_file = File::open(input_path)?;
    let total_size = input_file.metadata()?.len();
    let mut reader = BufReader::new(input_file);

    let mut salt = [0u8; SALT_LEN];
    let mut base_nonce = [0u8; BASE_NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut base_nonce);

    let key = derive_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| VaultError::CryptoError("Panjang kunci tidak sesuai".to_string()))?;

    let output_file = File::create(temp_path)?;
    let mut writer = BufWriter::new(output_file);

    let header = VaultHeader { salt, base_nonce };
    header.write_to(&mut writer)?;

    let mut current = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut next = Zeroizing::new(vec![0u8; CHUNK_SIZE]);

    let mut curr_len = read_full(&mut reader, current.as_mut_slice())?;
    let mut chunk_index: u64 = 0;
    let mut processed: u64 = 0;
    let mut last_pct: Option<u8> = None;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(VaultError::Cancelled);
        }

        let next_len = read_full(&mut reader, next.as_mut_slice())?;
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

        writer.write_all(&[if is_last { 1 } else { 0 }])?;
        writer.write_all(&cipher_len.to_le_bytes())?;
        writer.write_all(&ciphertext)?;

        processed = processed.saturating_add(curr_len as u64);
        report_progress(processed, total_size, &mut last_pct, on_progress);

        if is_last {
            break;
        }

        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| VaultError::CryptoError("Jumlah potongan melebihi batas".to_string()))?;

        std::mem::swap(&mut current, &mut next);
        curr_len = next_len;
    }

    writer.flush()?;
    Ok(())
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
    let result = decrypt_inner(input_path, &temp_path, password, cancel, &mut on_progress);

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
        return result;
    }

    if let Err(err) = fs::rename(&temp_path, output_path) {
        let _ = fs::remove_file(&temp_path);
        return Err(VaultError::Io(err));
    }
    Ok(())
}

fn decrypt_inner(
    input_path: &Path,
    temp_path: &Path,
    password: &[u8],
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(u8),
) -> Result<(), VaultError> {
    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let input_file = File::open(input_path)?;
    let total_size = input_file.metadata()?.len();
    let mut reader = BufReader::new(input_file);

    let header = VaultHeader::read_from(&mut reader)?;
    let key = derive_key(password, &header.salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| VaultError::CryptoError("Panjang kunci tidak sesuai".to_string()))?;

    let output_file = File::create(temp_path)?;
    let mut writer = BufWriter::new(output_file);

    let mut cipher_buf = vec![0u8; CHUNK_SIZE + TAG_LEN];
    let mut chunk_index: u64 = 0;
    let mut bytes_read: u64 = (4 + 1 + SALT_LEN + BASE_NONCE_LEN) as u64;
    let mut last_pct: Option<u8> = None;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(VaultError::Cancelled);
        }

        let mut flag = [0u8; 1];
        if read_full(&mut reader, &mut flag)? != 1 {
            return Err(VaultError::InvalidFormat(
                "Potongan data tidak lengkap (penanda hilang)".to_string(),
            ));
        }
        if flag[0] > 1 {
            return Err(VaultError::InvalidFormat(
                "Nilai penanda potongan tidak valid".to_string(),
            ));
        }
        let is_last = flag[0] == 1;

        let mut len_bytes = [0u8; 4];
        if read_full(&mut reader, &mut len_bytes)? != 4 {
            return Err(VaultError::InvalidFormat(
                "Potongan data tidak lengkap (panjang tidak terbaca)".to_string(),
            ));
        }
        let cipher_len = u32::from_le_bytes(len_bytes) as usize;
        if cipher_len < TAG_LEN || cipher_len > CHUNK_SIZE + TAG_LEN {
            return Err(VaultError::InvalidFormat(
                "Ukuran potongan berada di luar batas wajar".to_string(),
            ));
        }

        if read_full(&mut reader, &mut cipher_buf[..cipher_len])? != cipher_len {
            return Err(VaultError::InvalidFormat(
                "Isi potongan file terpotong sebelum selesai".to_string(),
            ));
        }

        let nonce_bytes = header.build_nonce(chunk_index);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let aad = header.build_aad(chunk_index, is_last);

        let mut plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &cipher_buf[..cipher_len],
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::WrongPasswordOrCorrupted)?;

        writer.write_all(&plaintext)?;
        plaintext.zeroize();

        bytes_read = bytes_read.saturating_add(5 + cipher_len as u64);
        report_progress(bytes_read, total_size, &mut last_pct, on_progress);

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

    writer.flush()?;
    Ok(())
}