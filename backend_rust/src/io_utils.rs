use std::fs::{self, File};
use std::path::{Path, PathBuf};

use crate::error::VaultError;
use crate::format::{CHUNK_HEADER_LEN, CHUNK_SIZE, HEADER_LEN, TAG_LEN};
use crate::platform_win;

const DISK_SAFETY_MARGIN_BYTES: u64 = 64 * 1024;

pub struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    pub fn create_file(path: PathBuf) -> Result<(Self, File), VaultError> {
        let normalized = platform_win::normalize_long_path(&path);
        let file = platform_win::create_write_exclusive(&normalized)?;
        Ok((
            Self {
                path: normalized,
                active: true,
            },
            file,
        ))
    }

    pub fn commit(mut self, final_path: &Path) -> Result<(), VaultError> {
        platform_win::rename_with_retry(&self.path, final_path)?;
        self.active = false;
        Ok(())
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = platform_win::remove_file_with_retry(&self.path);
        }
    }
}

pub fn validate_input_file(input_path: &Path) -> Result<(), VaultError> {
    let norm_in = platform_win::normalize_long_path(input_path);
    if !norm_in.is_file() {
        return Err(VaultError::InvalidInput(
            "File sumber tidak ditemukan atau berupa folder".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_paths(input_path: &Path, output_path: &Path) -> Result<(), VaultError> {
    validate_input_file(input_path)?;
    let norm_in = platform_win::normalize_long_path(input_path);
    let norm_out = platform_win::normalize_long_path(output_path);
    if norm_out.is_dir() {
        return Err(VaultError::InvalidInput(
            "Lokasi tujuan harus berupa nama file, bukan folder".to_string(),
        ));
    }

    let input_canon = fs::canonicalize(&norm_in)?;
    if let Ok(output_canon) = fs::canonicalize(&norm_out) {
        if input_canon == output_canon {
            return Err(VaultError::InvalidInput(
                "File sumber dan file tujuan tidak boleh sama".to_string(),
            ));
        }
    }
    Ok(())
}

pub fn temp_path_for(output_path: &Path) -> PathBuf {
    let mut temp = output_path.as_os_str().to_os_string();
    temp.push(".vaulttmp");
    PathBuf::from(temp)
}

pub fn estimate_encrypted_size(plain_size: u64) -> u64 {
    let chunk_size = CHUNK_SIZE as u64;
    let overhead_per_chunk = (CHUNK_HEADER_LEN + TAG_LEN) as u64;
    let num_chunks = if plain_size == 0 {
        1
    } else {
        plain_size.div_ceil(chunk_size)
    };

    (HEADER_LEN as u64)
        .saturating_add(plain_size)
        .saturating_add(num_chunks.saturating_mul(overhead_per_chunk))
}

pub fn ensure_disk_space(output_path: &Path, required_bytes: u64) -> Result<(), VaultError> {
    let target_dir = match output_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };

    if let Some(available) = platform_win::query_available_disk_bytes(target_dir) {
        let needed = required_bytes.saturating_add(DISK_SAFETY_MARGIN_BYTES);
        if available < needed {
            return Err(VaultError::DiskFull {
                required: needed,
                available,
            });
        }
    }
    Ok(())
}