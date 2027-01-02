use std::fs::File;
use std::io::{BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::crypto::report_progress;
use crate::error::VaultError;
use crate::format::{
    parse_chunk_header, read_full, VaultEnvelopeV2, BASE_NONCE_LEN, CHUNK_HEADER_LEN, CHUNK_SIZE,
    DEK_LEN, FORMAT_VERSION_V2, MAGIC, MAX_CHUNK_FRAME_LEN, MAX_METADATA_CIPHER_LEN,
    MIN_VAULT_V2_FILE_LEN, NONCE_LEN, SALT_LEN, TAG_LEN, V2_ENVELOPE_LEN, V2_INNER_PREFIX_LEN,
};
use crate::io_utils::{
    ensure_disk_space, estimate_encrypted_size, temp_path_for, validate_input_file, validate_paths,
    TempFileGuard,
};
use crate::kdf::{self, KdfParams};
use crate::memory::LockedBytes;
use crate::metadata::{VaultMetadata, MAX_FILENAME_BYTES};
use crate::platform_win::{ensure_dir_writable, normalize_long_path, open_read_shared, KeepAwakeGuard};

const V2_CHUNK_AAD_LEN: usize = 4 + 1 + 4 + BASE_NONCE_LEN + 8 + 1;

struct V2HeaderContext {
    envelope: VaultEnvelopeV2,
    base_nonce: [u8; BASE_NONCE_LEN],
    metadata_cipher: Vec<u8>,
    payload_offset: u64,
}

pub fn encrypt_file_v2<F>(
    input_path: &Path,
    output_path: &Path,
    password: &[u8],
    kdf_params: KdfParams,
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
    kdf::validate_params(&kdf_params)?;

    let temp_path = temp_path_for(output_path);
    let temp_guard = encrypt_inner_v2(
        input_path,
        temp_path,
        password,
        kdf_params,
        cancel,
        &mut on_progress,
    )?;
    temp_guard.commit(output_path)?;
    Ok(())
}

fn encrypt_inner_v2(
    input_path: &Path,
    temp_path: PathBuf,
    password: &[u8],
    kdf_params: KdfParams,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(u8),
) -> Result<TempFileGuard, VaultError> {
    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let _keep_awake = KeepAwakeGuard::acquire();
    let open_path = normalize_long_path(input_path);
    let mut input_file = open_read_shared(&open_path)?;
    let file_meta = input_file.metadata()?;
    let total_size = file_meta.len();

    ensure_dir_writable(&temp_path)?;
    let v2_overhead = (V2_ENVELOPE_LEN + V2_INNER_PREFIX_LEN + MAX_FILENAME_BYTES + 32 + TAG_LEN) as u64;
    ensure_disk_space(
        &temp_path,
        estimate_encrypted_size(total_size).saturating_add(v2_overhead),
    )?;

    let mut metadata = VaultMetadata::from_path(&open_path)?;
    metadata.original_size = total_size;
    if let Some(secs) = file_meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
    {
        metadata.modified_unix_secs = secs;
    }

    let mut salt = [0u8; SALT_LEN];
    let mut wrap_nonce = [0u8; NONCE_LEN];
    let mut base_nonce = [0u8; BASE_NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut wrap_nonce);
    OsRng.fill_bytes(&mut base_nonce);

    let mut dek = LockedBytes::zeroed(DEK_LEN)?;
    OsRng.fill_bytes(dek.as_mut_slice());

    let metadata_cipher = metadata.encrypt(&dek, &base_nonce)?;
    let meta_len_u32 = u32::try_from(metadata_cipher.len())
        .map_err(|_| VaultError::InvalidFormat("Ukuran metadata melebihi batas".to_string()))?;

    let kek = kdf::derive_key_with_params(password, &salt, &kdf_params)?;
    let envelope = VaultEnvelopeV2::seal_dek(&dek, &kek, kdf_params, salt, wrap_nonce)?;
    drop(kek);

    let cipher = XChaCha20Poly1305::new_from_slice(dek.as_slice())
        .map_err(|_| VaultError::CryptoError("Panjang kunci utama tidak sesuai".to_string()))?;

    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let (temp_guard, mut output_file) = TempFileGuard::create_file(temp_path)?;
    output_file.write_all(&envelope.to_bytes())?;
    output_file.write_all(&base_nonce)?;
    output_file.write_all(&meta_len_u32.to_le_bytes())?;
    output_file.write_all(&metadata_cipher)?;

    let mut current = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut next = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
    let mut frame_buf = Zeroizing::new(Vec::with_capacity(CHUNK_HEADER_LEN + MAX_CHUNK_FRAME_LEN));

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

        let nonce_bytes = build_v2_nonce(&base_nonce, chunk_index);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let aad = build_v2_chunk_aad(&base_nonce, chunk_index, is_last);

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
        output_file.write_all(frame_buf.as_slice())?;

        processed = processed.saturating_add(curr_len as u64);
        report_progress(processed, total_size, &mut last_pct, &mut last_emit, on_progress);

        if is_last {
            break;
        }

        // Batasi indeks di bawah u64::MAX karena u64::MAX dipakai khusus nonce metadata.
        chunk_index = chunk_index
            .checked_add(1)
            .filter(|&idx| idx < u64::MAX)
            .ok_or_else(|| VaultError::CryptoError("Jumlah potongan melebihi batas".to_string()))?;

        std::mem::swap(&mut current, &mut next);
        curr_len = next_len;
    }

    if processed != total_size {
        return Err(VaultError::Io(std::io::Error::new(
            ErrorKind::UnexpectedEof,
            "Ukuran file sumber berubah saat proses enkripsi",
        )));
    }

    output_file.flush()?;
    output_file.sync_all()?;
    drop(output_file);
    Ok(temp_guard)
}

pub fn decrypt_file_v2<F>(
    input_path: &Path,
    output_path: &Path,
    password: &[u8],
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<VaultMetadata, VaultError>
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
    let (temp_guard, metadata) =
        decrypt_inner_v2(input_path, temp_path, password, cancel, &mut on_progress)?;
    temp_guard.commit(output_path)?;
    Ok(metadata)
}

fn decrypt_inner_v2(
    input_path: &Path,
    temp_path: PathBuf,
    password: &[u8],
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(u8),
) -> Result<(TempFileGuard, VaultMetadata), VaultError> {
    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let _keep_awake = KeepAwakeGuard::acquire();
    let input_file = open_read_shared(input_path)?;
    let total_size = input_file.metadata()?.len();
    let mut reader = BufReader::with_capacity(MAX_CHUNK_FRAME_LEN, input_file);

    let ctx = read_v2_context(&mut reader, total_size)?;
    ensure_dir_writable(&temp_path)?;
    ensure_disk_space(&temp_path, total_size.saturating_sub(ctx.payload_offset))?;

    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let kek = kdf::derive_key_with_params(password, &ctx.envelope.salt, &ctx.envelope.kdf_params)?;
    let dek = ctx.envelope.unwrap_dek(&kek)?;
    drop(kek);

    let metadata = VaultMetadata::decrypt(&ctx.metadata_cipher, &dek, &ctx.base_nonce)?;

    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let (temp_guard, mut output_file) = TempFileGuard::create_file(temp_path)?;
    process_v2_chunks(
        &mut reader,
        total_size,
        ctx.payload_offset,
        &ctx.base_nonce,
        &dek,
        metadata.original_size,
        Some(&mut output_file),
        cancel,
        on_progress,
    )?;

    output_file.flush()?;
    output_file.sync_all()?;
    drop(output_file);
    Ok((temp_guard, metadata))
}

pub fn verify_file_v2<F>(
    input_path: &Path,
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
    validate_input_file(input_path)?;

    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let _keep_awake = KeepAwakeGuard::acquire();
    let input_file = open_read_shared(input_path)?;
    let total_size = input_file.metadata()?.len();
    let mut reader = BufReader::with_capacity(MAX_CHUNK_FRAME_LEN, input_file);

    let ctx = read_v2_context(&mut reader, total_size)?;

    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let kek = kdf::derive_key_with_params(password, &ctx.envelope.salt, &ctx.envelope.kdf_params)?;
    let dek = ctx.envelope.unwrap_dek(&kek)?;
    drop(kek);

    let metadata = VaultMetadata::decrypt(&ctx.metadata_cipher, &dek, &ctx.base_nonce)?;

    process_v2_chunks(
        &mut reader,
        total_size,
        ctx.payload_offset,
        &ctx.base_nonce,
        &dek,
        metadata.original_size,
        None,
        cancel,
        &mut on_progress,
    )
}

fn read_v2_context(reader: &mut impl Read, total_size: u64) -> Result<V2HeaderContext, VaultError> {
    if total_size < MIN_VAULT_V2_FILE_LEN {
        return Err(VaultError::InvalidFormat(
            "Ukuran file terlalu kecil untuk menjadi file brankas .vault v2 yang utuh".to_string(),
        ));
    }

    let mut env_buf = [0u8; V2_ENVELOPE_LEN];
    if read_full(reader, &mut env_buf)? != V2_ENVELOPE_LEN {
        return Err(VaultError::InvalidFormat(
            "Amplop header file brankas v2 tidak lengkap".to_string(),
        ));
    }

    let envelope = VaultEnvelopeV2::from_bytes(&env_buf)?;
    kdf::validate_params(&envelope.kdf_params)?;

    let mut inner_prefix = [0u8; V2_INNER_PREFIX_LEN];
    if read_full(reader, &mut inner_prefix)? != V2_INNER_PREFIX_LEN {
        return Err(VaultError::InvalidFormat(
            "Header internal file brankas v2 tidak lengkap".to_string(),
        ));
    }

    let mut base_nonce = [0u8; BASE_NONCE_LEN];
    base_nonce.copy_from_slice(&inner_prefix[..BASE_NONCE_LEN]);
    let meta_len_bytes: [u8; 4] = inner_prefix[BASE_NONCE_LEN..BASE_NONCE_LEN + 4]
        .try_into()
        .map_err(|_| VaultError::InvalidFormat("Panjang metadata tidak terbaca".to_string()))?;
    let meta_len = u32::from_le_bytes(meta_len_bytes) as usize;
    if meta_len < TAG_LEN || meta_len > MAX_METADATA_CIPHER_LEN {
        return Err(VaultError::InvalidFormat(
            "Ukuran metadata terenkripsi berada di luar batas wajar".to_string(),
        ));
    }

    let payload_offset = (V2_ENVELOPE_LEN as u64)
        .saturating_add(V2_INNER_PREFIX_LEN as u64)
        .saturating_add(meta_len as u64);
    let min_total = payload_offset.saturating_add((CHUNK_HEADER_LEN + TAG_LEN) as u64);
    if total_size < min_total {
        return Err(VaultError::InvalidFormat(
            "Ukuran file brankas v2 tidak mencukupi untuk metadata dan potongan data".to_string(),
        ));
    }

    let mut metadata_cipher = vec![0u8; meta_len];
    if read_full(reader, &mut metadata_cipher)? != meta_len {
        return Err(VaultError::InvalidFormat(
            "Isi metadata terenkripsi terpotong sebelum selesai".to_string(),
        ));
    }

    Ok(V2HeaderContext {
        envelope,
        base_nonce,
        metadata_cipher,
        payload_offset,
    })
}

#[allow(clippy::too_many_arguments)]
fn process_v2_chunks(
    reader: &mut impl Read,
    total_size: u64,
    payload_offset: u64,
    base_nonce: &[u8; BASE_NONCE_LEN],
    dek: &LockedBytes,
    expected_plain_size: u64,
    mut output: Option<&mut File>,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(u8),
) -> Result<(), VaultError> {
    let cipher = XChaCha20Poly1305::new_from_slice(dek.as_slice())
        .map_err(|_| VaultError::CryptoError("Panjang kunci utama tidak sesuai".to_string()))?;

    let mut chunk_header = [0u8; CHUNK_HEADER_LEN];
    let mut cipher_buf = Zeroizing::new(vec![0u8; MAX_CHUNK_FRAME_LEN]);
    let mut chunk_index: u64 = 0;
    let mut bytes_read = payload_offset;
    let mut plain_written: u64 = 0;
    let mut last_pct: Option<u8> = None;
    let mut last_emit: Option<Instant> = None;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(VaultError::Cancelled);
        }

        if read_full(reader, &mut chunk_header)? != CHUNK_HEADER_LEN {
            return Err(VaultError::InvalidFormat(
                "Potongan data tidak lengkap (header potongan terpotong)".to_string(),
            ));
        }

        let (is_last, cipher_len) = parse_chunk_header(&chunk_header)?;

        if read_full(reader, &mut cipher_buf[..cipher_len])? != cipher_len {
            return Err(VaultError::InvalidFormat(
                "Isi potongan file terpotong sebelum selesai".to_string(),
            ));
        }

        let nonce_bytes = build_v2_nonce(base_nonce, chunk_index);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let aad = build_v2_chunk_aad(base_nonce, chunk_index, is_last);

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

        plain_written = plain_written
            .checked_add(plaintext.len() as u64)
            .ok_or_else(|| {
                VaultError::InvalidFormat("Ukuran hasil dekripsi melampaui batas".to_string())
            })?;

        if let Some(ref mut file) = output {
            file.write_all(plaintext.as_slice())?;
        }

        bytes_read = bytes_read.saturating_add(CHUNK_HEADER_LEN as u64 + cipher_len as u64);
        report_progress(bytes_read, total_size, &mut last_pct, &mut last_emit, on_progress);

        if is_last {
            break;
        }

        chunk_index = chunk_index
            .checked_add(1)
            .filter(|&idx| idx < u64::MAX)
            .ok_or_else(|| VaultError::CryptoError("Jumlah potongan melebihi batas".to_string()))?;
    }

    let mut trailing = [0u8; 1];
    if read_full(reader, &mut trailing)? != 0 {
        return Err(VaultError::InvalidFormat(
            "Ditemukan data tambahan di luar akhir brankas".to_string(),
        ));
    }

    if plain_written != expected_plain_size {
        return Err(VaultError::InvalidFormat(
            "Ukuran data hasil dekripsi tidak cocok dengan metadata".to_string(),
        ));
    }

    Ok(())
}

fn build_v2_nonce(base_nonce: &[u8; BASE_NONCE_LEN], chunk_index: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..BASE_NONCE_LEN].copy_from_slice(base_nonce);
    nonce[BASE_NONCE_LEN..].copy_from_slice(&chunk_index.to_le_bytes());
    nonce
}

fn build_v2_chunk_aad(
    base_nonce: &[u8; BASE_NONCE_LEN],
    chunk_index: u64,
    is_last: bool,
) -> [u8; V2_CHUNK_AAD_LEN] {
    let mut aad = [0u8; V2_CHUNK_AAD_LEN];
    let mut pos = 0;

    aad[pos..pos + 4].copy_from_slice(MAGIC);
    pos += 4;
    aad[pos] = FORMAT_VERSION_V2;
    pos += 1;
    aad[pos..pos + 4].copy_from_slice(b"DATA");
    pos += 4;
    aad[pos..pos + BASE_NONCE_LEN].copy_from_slice(base_nonce);
    pos += BASE_NONCE_LEN;
    aad[pos..pos + 8].copy_from_slice(&chunk_index.to_le_bytes());
    pos += 8;
    aad[pos] = if is_last { 1 } else { 0 };

    aad
}