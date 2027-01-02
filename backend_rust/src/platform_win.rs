use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::error::VaultError;

const MAX_RETRY_ATTEMPTS: usize = 6;
const RETRY_BASE_DELAY_MS: u64 = 40;

static PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};

    use crate::error::VaultError;

    const MEM_COMMIT: u32 = 0x0000_1000;
    const MEM_RESERVE: u32 = 0x0000_2000;
    const MEM_RELEASE: u32 = 0x0000_8000;
    const PAGE_READWRITE: u32 = 0x04;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const ES_CONTINUOUS: u32 = 0x8000_0000;
    const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
    const LONG_PATH_THRESHOLD_UTF16: usize = 240;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(
            lp_address: *mut c_void,
            dw_size: usize,
            fl_allocation_type: u32,
            fl_protect: u32,
        ) -> *mut c_void;
        fn VirtualFree(lp_address: *mut c_void, dw_size: usize, dw_free_type: u32) -> i32;
        fn VirtualLock(lp_address: *mut c_void, dw_size: usize) -> i32;
        fn VirtualUnlock(lp_address: *mut c_void, dw_size: usize) -> i32;
        fn GetDiskFreeSpaceExW(
            lp_directory_name: *const u16,
            lp_free_bytes_available_to_caller: *mut u64,
            lp_total_number_of_bytes: *mut u64,
            lp_total_number_of_free_bytes: *mut u64,
        ) -> i32;
        fn SetThreadExecutionState(es_flags: u32) -> u32;
    }

    pub fn alloc_locked(len: usize) -> Result<(*mut u8, bool), VaultError> {
        if len == 0 {
            return Ok((std::ptr::null_mut(), false));
        }

        let raw = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if raw.is_null() {
            return Err(VaultError::CryptoError(
                "Gagal mengalokasikan memori aman di sistem operasi".to_string(),
            ));
        }

        // Jika kuota working set penuh, proses tetap lanjut dan memori tetap ditimpa nol saat Drop.
        let locked = unsafe { VirtualLock(raw, len) != 0 };
        Ok((raw.cast::<u8>(), locked))
    }

    pub fn free_locked(ptr: *mut u8, len: usize, locked: bool) {
        if ptr.is_null() {
            return;
        }
        let raw = ptr.cast::<c_void>();
        unsafe {
            if locked {
                let _ = VirtualUnlock(raw, len);
            }
            let _ = VirtualFree(raw, 0, MEM_RELEASE);
        }
    }

    pub fn normalize_long_path(path: &Path) -> PathBuf {
        if path.as_os_str().is_empty() {
            return path.to_path_buf();
        }
        let Some(raw_str) = path.to_str() else {
            return path.to_path_buf();
        };
        if raw_str.starts_with(r"\\?\") || raw_str.starts_with(r"\\.\") {
            return path.to_path_buf();
        }

        let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        if abs.as_os_str().encode_wide().count() < LONG_PATH_THRESHOLD_UTF16 {
            return path.to_path_buf();
        }
        let Some(abs_str) = abs.to_str() else {
            return abs;
        };
        if abs_str.starts_with(r"\\?\") || abs_str.starts_with(r"\\.\") {
            return abs;
        }

        let cleaned = abs_str.replace('/', r"\");
        if let Some(unc) = cleaned.strip_prefix(r"\\") {
            PathBuf::from(format!(r"\\?\UNC\{unc}"))
        } else {
            PathBuf::from(format!(r"\\?\{cleaned}"))
        }
    }

    pub fn query_available_disk_bytes(dir: &Path) -> Option<u64> {
        let normalized = normalize_long_path(dir);
        let wide: Vec<u16> = normalized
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

    pub fn open_read_shared(path: &Path) -> Result<File, VaultError> {
        let target = normalize_long_path(path);
        // Hanya mengizinkan baca bersama agar aplikasi lain tidak mengubah file saat sedang diproses.
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(target)?;
        Ok(file)
    }

    pub fn create_write_exclusive(path: &Path) -> Result<File, VaultError> {
        let target = normalize_long_path(path);
        // Kunci akses penuh pada file .vaulttmp selama proses penulisan berlangsung.
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(target)?;
        Ok(file)
    }

    pub fn is_transient_file_lock(err: &io::Error) -> bool {
        // 32 = ERROR_SHARING_VIOLATION, 33 = ERROR_LOCK_VIOLATION, 5 = ERROR_ACCESS_DENIED sementara.
        matches!(err.raw_os_error(), Some(32) | Some(33) | Some(5))
    }

    pub struct KeepAwakeGuard {
        active: bool,
    }

    impl KeepAwakeGuard {
        pub fn acquire() -> Self {
            let prev = unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) };
            Self { active: prev != 0 }
        }
    }

    impl Drop for KeepAwakeGuard {
        fn drop(&mut self) {
            if self.active {
                unsafe {
                    let _ = SetThreadExecutionState(ES_CONTINUOUS);
                }
                self.active = false;
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::fs::File;
    use std::io;
    use std::path::{Path, PathBuf};

    use crate::error::VaultError;

    pub fn normalize_long_path(path: &Path) -> PathBuf {
        path.to_path_buf()
    }

    pub fn query_available_disk_bytes(_dir: &Path) -> Option<u64> {
        None
    }

    pub fn open_read_shared(path: &Path) -> Result<File, VaultError> {
        Ok(File::open(path)?)
    }

    pub fn create_write_exclusive(path: &Path) -> Result<File, VaultError> {
        Ok(File::create(path)?)
    }

    pub fn is_transient_file_lock(_err: &io::Error) -> bool {
        false
    }

    pub struct KeepAwakeGuard;

    impl KeepAwakeGuard {
        pub fn acquire() -> Self {
            Self
        }
    }
}

#[cfg(windows)]
pub use imp::{alloc_locked, free_locked};
pub use imp::{
    create_write_exclusive, normalize_long_path, open_read_shared, query_available_disk_bytes,
    KeepAwakeGuard,
};

pub fn rename_with_retry(from: &Path, to: &Path) -> Result<(), std::io::Error> {
    let src = normalize_long_path(from);
    let dst = normalize_long_path(to);
    let mut attempt = 0usize;
    loop {
        match std::fs::rename(&src, &dst) {
            Ok(()) => return Ok(()),
            Err(err) if imp::is_transient_file_lock(&err) && attempt + 1 < MAX_RETRY_ATTEMPTS => {
                attempt += 1;
                thread::sleep(Duration::from_millis(RETRY_BASE_DELAY_MS * attempt as u64));
            }
            Err(err) => return Err(err),
        }
    }
}

pub fn remove_file_with_retry(path: &Path) -> Result<(), std::io::Error> {
    let target = normalize_long_path(path);
    let mut attempt = 0usize;
    loop {
        match std::fs::remove_file(&target) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) if imp::is_transient_file_lock(&err) && attempt + 1 < MAX_RETRY_ATTEMPTS => {
                attempt += 1;
                thread::sleep(Duration::from_millis(RETRY_BASE_DELAY_MS * attempt as u64));
            }
            Err(err) => return Err(err),
        }
    }
}

pub fn ensure_dir_writable(output_path: &Path) -> Result<(), VaultError> {
    let target_dir = match output_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let norm_dir = normalize_long_path(target_dir);
    if !norm_dir.is_dir() {
        return Err(VaultError::InvalidInput(
            "Folder tujuan tidak ditemukan".to_string(),
        ));
    }

    let pid = std::process::id();
    for _ in 0..4 {
        let seq = PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let probe_path =
            normalize_long_path(&target_dir.join(format!(".rvlt_probe_{pid}_{seq}")));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe_path)
        {
            Ok(file) => {
                drop(file);
                let _ = remove_file_with_retry(&probe_path);
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(VaultError::Io(err)),
        }
    }

    Ok(())
}