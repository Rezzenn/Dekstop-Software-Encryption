use std::fs::{self, File};
use std::path::{Path, PathBuf};

use crate::error::VaultError;
use crate::format::{CHUNK_HEADER_LEN, CHUNK_SIZE, HEADER_LEN, TAG_LEN};

const DISK_SAFETY_MARGIN_BYTES: u64 = 64 * 1024;

pub struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    pub fn create_file(path: PathBuf) -> Result<(Self, File), VaultError> {
        let file = File::create(&path)?;
        Ok((Self { path, active: true }, file))
    }

    pub fn commit(mut self, final_path: &Path) -> Result<(), VaultError> {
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

pub fn validate_input_file(input_path: &Path) -> Result<(), VaultError> {
    if !input_path.is_file() {
        return Err(VaultError::InvalidInput(
            "File sumber tidak ditemukan atau berupa folder".to_string(),
        ));
    }
    Ok(())
}

pub fn validate_paths(input_path: &Path, output_path: &Path) -> Result<(), VaultError> {
    validate_input_file(input_path)?;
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

    if let Some(available) = query_available_disk_bytes(target_dir) {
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

#[cfg(windows)]
fn query_available_disk_bytes(dir: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
    }

    let wide: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut available: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };

    if ok != 0 { Some(available) } else { None }
}

#[cfg(not(windows))]
fn query_available_disk_bytes(_dir: &Path) -> Option<u64> {
    None
}