mod crypto;
mod error;
mod format;
mod inspect;
mod io_utils;
mod kdf;
mod memory;
mod metadata;
mod platform_win;
mod rekey;
mod session;
mod v2;
mod verify;

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::slice;
use std::sync::atomic::Ordering;

use crate::error::{VaultError, STATUS_INTERNAL_PANIC, STATUS_OK};
use crate::format::{read_full, FORMAT_VERSION, FORMAT_VERSION_V2, MAGIC};
use crate::memory::LockedBytes;
pub use crate::session::VaultSession;

const MAX_PASSWORD_LEN: usize = 64 * 1024;
const ABI_VERSION: u32 = 2;

fn clear_error(error_out: *mut *mut c_char) {
    if !error_out.is_null() {
        unsafe {
            *error_out = std::ptr::null_mut();
        }
    }
}

fn write_error(error_out: *mut *mut c_char, message: &str) {
    if error_out.is_null() {
        return;
    }
    let clean = message.replace('\0', " ");
    if let Ok(c_msg) = CString::new(clean) {
        unsafe {
            *error_out = c_msg.into_raw();
        }
    }
}

fn read_session<'a>(ptr: *const VaultSession) -> Result<&'a VaultSession, VaultError> {
    if ptr.is_null() {
        return Err(VaultError::InvalidInput(
            "Sesi operasi tidak valid".to_string(),
        ));
    }
    Ok(unsafe { &*ptr })
}

fn read_path(ptr: *const c_char, label: &str) -> Result<PathBuf, VaultError> {
    if ptr.is_null() {
        return Err(VaultError::InvalidInput(format!("{label} kosong")));
    }
    let c_str = unsafe { CStr::from_ptr(ptr) };
    let text = c_str
        .to_str()
        .map_err(|_| VaultError::InvalidInput(format!("{label} bukan teks UTF-8 yang valid")))?;
    if text.trim().is_empty() {
        return Err(VaultError::InvalidInput(format!("{label} tidak boleh kosong")));
    }
    Ok(PathBuf::from(text))
}

fn read_password(ptr: *const u8, len: usize) -> Result<LockedBytes, VaultError> {
    if ptr.is_null() || len == 0 {
        return Err(VaultError::InvalidInput(
            "Kata sandi tidak boleh kosong".to_string(),
        ));
    }
    if len > MAX_PASSWORD_LEN {
        return Err(VaultError::InvalidInput(
            "Kata sandi melebihi batas panjang maksimum (64 KB)".to_string(),
        ));
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    LockedBytes::from_slice(bytes)
}

fn peek_vault_version(input_path: &Path) -> Result<u8, VaultError> {
    let mut file = platform_win::open_read_shared(input_path)?;
    let mut prefix = [0u8; 5];
    if read_full(&mut file, &mut prefix)? != prefix.len() {
        return Err(VaultError::InvalidFormat(
            "Header file terlalu pendek atau kosong".to_string(),
        ));
    }
    if &prefix[0..4] != MAGIC {
        return Err(VaultError::InvalidFormat(
            "File ini bukan file brankas .vault yang dikenali".to_string(),
        ));
    }
    Ok(prefix[4])
}

fn execute_ffi<F>(error_out: *mut *mut c_char, action: F) -> i32
where
    F: FnOnce() -> Result<(), VaultError>,
{
    clear_error(error_out);

    match catch_unwind(AssertUnwindSafe(action)) {
        Ok(Ok(())) => STATUS_OK,
        Ok(Err(err)) => {
            write_error(error_out, &err.to_string());
            err.status_code()
        }
        Err(_) => {
            write_error(error_out, "Terjadi kesalahan internal di backend Rust");
            STATUS_INTERNAL_PANIC
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_abi_version() -> u32 {
    ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_session_create() -> *mut VaultSession {
    let result = catch_unwind(|| Box::into_raw(Box::new(VaultSession::new())));
    result.unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_session_cancel(session: *const VaultSession) {
    if !session.is_null() {
        unsafe {
            (*session).cancel();
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_session_free(session: *mut VaultSession) {
    if !session.is_null() {
        unsafe {
            drop(Box::from_raw(session));
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_encrypt_file(
    session: *const VaultSession,
    input_path: *const c_char,
    output_path: *const c_char,
    password: *const u8,
    password_len: usize,
    progress_cb: Option<extern "C" fn(u8)>,
    error_out: *mut *mut c_char,
) -> i32 {
    execute_ffi(error_out, || {
        let session_ref = read_session(session)?;
        let _op_guard = session_ref.try_acquire()?;
        let cancel_flag = session_ref.cancel_flag();
        let input = read_path(input_path, "Path file sumber")?;
        let output = read_path(output_path, "Path file tujuan")?;
        let pwd = read_password(password, password_len)?;

        crypto::encrypt_file(&input, &output, pwd.as_slice(), cancel_flag, |pct| {
            if let Some(cb) = progress_cb {
                cb(pct);
            }
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_encrypt_file_v2(
    session: *const VaultSession,
    input_path: *const c_char,
    output_path: *const c_char,
    password: *const u8,
    password_len: usize,
    progress_cb: Option<extern "C" fn(u8)>,
    error_out: *mut *mut c_char,
) -> i32 {
    execute_ffi(error_out, || {
        let session_ref = read_session(session)?;
        let _op_guard = session_ref.try_acquire()?;
        let cancel_flag = session_ref.cancel_flag();
        let input = read_path(input_path, "Path file sumber")?;
        let output = read_path(output_path, "Path file tujuan")?;
        let pwd = read_password(password, password_len)?;

        v2::encrypt_file_v2(
            &input,
            &output,
            pwd.as_slice(),
            kdf::KdfParams::default_v2(),
            cancel_flag,
            |pct| {
                if let Some(cb) = progress_cb {
                    cb(pct);
                }
            },
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_decrypt_file(
    session: *const VaultSession,
    input_path: *const c_char,
    output_path: *const c_char,
    password: *const u8,
    password_len: usize,
    progress_cb: Option<extern "C" fn(u8)>,
    error_out: *mut *mut c_char,
) -> i32 {
    execute_ffi(error_out, || {
        let session_ref = read_session(session)?;
        let _op_guard = session_ref.try_acquire()?;
        let cancel_flag = session_ref.cancel_flag();
        let input = read_path(input_path, "Path file brankas")?;
        let output = read_path(output_path, "Path file hasil")?;
        let pwd = read_password(password, password_len)?;

        io_utils::validate_paths(&input, &output)?;
        if cancel_flag.load(Ordering::Acquire) {
            return Err(VaultError::Cancelled);
        }

        match peek_vault_version(&input)? {
            FORMAT_VERSION => {
                crypto::decrypt_file(&input, &output, pwd.as_slice(), cancel_flag, |pct| {
                    if let Some(cb) = progress_cb {
                        cb(pct);
                    }
                })
            }
            FORMAT_VERSION_V2 => {
                let _meta =
                    v2::decrypt_file_v2(&input, &output, pwd.as_slice(), cancel_flag, |pct| {
                        if let Some(cb) = progress_cb {
                            cb(pct);
                        }
                    })?;
                Ok(())
            }
            other => Err(VaultError::UnsupportedVersion(other)),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_verify_file(
    session: *const VaultSession,
    input_path: *const c_char,
    password: *const u8,
    password_len: usize,
    progress_cb: Option<extern "C" fn(u8)>,
    error_out: *mut *mut c_char,
) -> i32 {
    execute_ffi(error_out, || {
        let session_ref = read_session(session)?;
        let _op_guard = session_ref.try_acquire()?;
        let cancel_flag = session_ref.cancel_flag();
        let input = read_path(input_path, "Path file brankas")?;
        let pwd = read_password(password, password_len)?;

        io_utils::validate_input_file(&input)?;
        if cancel_flag.load(Ordering::Acquire) {
            return Err(VaultError::Cancelled);
        }

        match peek_vault_version(&input)? {
            FORMAT_VERSION => verify::verify_file(&input, pwd.as_slice(), cancel_flag, |pct| {
                if let Some(cb) = progress_cb {
                    cb(pct);
                }
            }),
            FORMAT_VERSION_V2 => {
                v2::verify_file_v2(&input, pwd.as_slice(), cancel_flag, |pct| {
                    if let Some(cb) = progress_cb {
                        cb(pct);
                    }
                })
            }
            other => Err(VaultError::UnsupportedVersion(other)),
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_inspect_file(
    input_path: *const c_char,
    info_json_out: *mut *mut c_char,
    error_out: *mut *mut c_char,
) -> i32 {
    clear_error(info_json_out);
    execute_ffi(error_out, || {
        let input = read_path(input_path, "Path file brankas")?;
        let info = inspect::inspect_file(&input)?;
        let json = inspect::to_json(&info);
        write_error(info_json_out, &json);
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_rekey_file(
    session: *const VaultSession,
    input_path: *const c_char,
    output_path: *const c_char,
    old_password: *const u8,
    old_password_len: usize,
    new_password: *const u8,
    new_password_len: usize,
    progress_cb: Option<extern "C" fn(u8)>,
    error_out: *mut *mut c_char,
) -> i32 {
    execute_ffi(error_out, || {
        let session_ref = read_session(session)?;
        let _op_guard = session_ref.try_acquire()?;
        let cancel_flag = session_ref.cancel_flag();
        let input = read_path(input_path, "Path file brankas")?;
        let output = read_path(output_path, "Path file tujuan")?;
        let old_pwd = read_password(old_password, old_password_len)?;
        let new_pwd = read_password(new_password, new_password_len)?;

        rekey::rekey_file(
            &input,
            &output,
            old_pwd.as_slice(),
            new_pwd.as_slice(),
            kdf::KdfParams::default_v2(),
            cancel_flag,
            |pct| {
                if let Some(cb) = progress_cb {
                    cb(pct);
                }
            },
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}