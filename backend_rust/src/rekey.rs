use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use rand::rngs::OsRng;
use rand::RngCore;

use crate::crypto::report_progress;
use crate::error::VaultError;
use crate::format::{
    read_full, VaultEnvelopeV2, CHUNK_SIZE, FORMAT_VERSION, FORMAT_VERSION_V2, MAGIC,
    MIN_VAULT_V2_FILE_LEN, NONCE_LEN, SALT_LEN, V2_ENVELOPE_LEN,
};
use crate::io_utils::{ensure_disk_space, temp_path_for, validate_paths, TempFileGuard};
use crate::kdf::{self, KdfParams};

pub fn rekey_file<F>(
    input_path: &Path,
    output_path: &Path,
    old_password: &[u8],
    new_password: &[u8],
    new_params: KdfParams,
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<(), VaultError>
where
    F: FnMut(u8),
{
    if old_password.is_empty() || new_password.is_empty() {
        return Err(VaultError::InvalidInput(
            "Kata sandi lama dan kata sandi baru tidak boleh kosong".to_string(),
        ));
    }
    validate_paths(input_path, output_path)?;
    kdf::validate_params(&new_params)?;

    let temp_path = temp_path_for(output_path);
    let temp_guard = rekey_inner(
        input_path,
        temp_path,
        old_password,
        new_password,
        new_params,
        cancel,
        &mut on_progress,
    )?;
    temp_guard.commit(output_path)?;
    Ok(())
}

fn rekey_inner(
    input_path: &Path,
    temp_path: PathBuf,
    old_password: &[u8],
    new_password: &[u8],
    new_params: KdfParams,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(u8),
) -> Result<TempFileGuard, VaultError> {
    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let mut input_file = File::open(input_path)?;
    let total_size = input_file.metadata()?.len();

    let mut prefix = [0u8; 5];
    if read_full(&mut input_file, &mut prefix)? != prefix.len() {
        return Err(VaultError::InvalidFormat(
            "Header file terlalu pendek atau kosong".to_string(),
        ));
    }
    if &prefix[0..4] != MAGIC {
        return Err(VaultError::InvalidFormat(
            "File ini bukan file brankas .vault yang dikenali".to_string(),
        ));
    }
    if prefix[4] == FORMAT_VERSION {
        return Err(VaultError::InvalidFormat(
            "Ganti kata sandi tanpa enkripsi ulang hanya didukung pada format .vault v2. Enkripsi ulang file ke v2 terlebih dahulu."
                .to_string(),
        ));
    }
    if prefix[4] != FORMAT_VERSION_V2 {
        return Err(VaultError::UnsupportedVersion(prefix[4]));
    }
    if total_size < MIN_VAULT_V2_FILE_LEN {
        return Err(VaultError::InvalidFormat(
            "Ukuran file terlalu kecil untuk menjadi file brankas .vault v2 yang utuh".to_string(),
        ));
    }

    let mut env_buf = [0u8; V2_ENVELOPE_LEN];
    env_buf[0..5].copy_from_slice(&prefix);
    if read_full(&mut input_file, &mut env_buf[5..])? != V2_ENVELOPE_LEN - 5 {
        return Err(VaultError::InvalidFormat(
            "Amplop header file brankas v2 tidak lengkap".to_string(),
        ));
    }

    let old_env = VaultEnvelopeV2::from_bytes(&env_buf)?;
    kdf::validate_params(&old_env.kdf_params)?;
    ensure_disk_space(&temp_path, total_size)?;

    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let old_kek = kdf::derive_key_with_params(old_password, &old_env.salt, &old_env.kdf_params)?;
    let dek = old_env.unwrap_dek(&old_kek)?;
    drop(old_kek);

    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let mut new_salt = [0u8; SALT_LEN];
    let mut new_wrap_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut new_salt);
    OsRng.fill_bytes(&mut new_wrap_nonce);

    let new_kek = kdf::derive_key_with_params(new_password, &new_salt, &new_params)?;
    let new_env = VaultEnvelopeV2::seal_dek(&dek, &new_kek, new_params, new_salt, new_wrap_nonce)?;
    drop(new_kek);
    drop(dek);

    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let (temp_guard, mut output_file) = TempFileGuard::create_file(temp_path)?;
    output_file.write_all(&new_env.to_bytes())?;

    let mut copy_buf = vec![0u8; CHUNK_SIZE];
    let mut copied: u64 = V2_ENVELOPE_LEN as u64;
    let mut last_pct: Option<u8> = None;
    let mut last_emit: Option<Instant> = None;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(VaultError::Cancelled);
        }

        let n = read_full(&mut input_file, &mut copy_buf)?;
        if n == 0 {
            break;
        }

        output_file.write_all(&copy_buf[..n])?;
        copied = copied.saturating_add(n as u64);
        report_progress(copied, total_size, &mut last_pct, &mut last_emit, on_progress);
    }

    if copied != total_size {
        return Err(VaultError::Io(std::io::Error::new(
            ErrorKind::UnexpectedEof,
            "Ukuran file sumber berubah saat proses ganti kata sandi",
        )));
    }

    output_file.flush()?;
    output_file.sync_all()?;
    drop(output_file);
    Ok(temp_guard)
}