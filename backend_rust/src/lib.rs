mod crypto;
mod error;
mod format;
mod inspect;
mod io_utils;
mod kdf;
mod memory;
mod metadata;
mod rekey;
mod verify;

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{VaultError, STATUS_INTERNAL_PANIC, STATUS_OK};
use crate::memory::LockedBytes;

const MAX_PASSWORD_LEN: usize = 64 * 1024;

pub struct VaultSession {
    cancelled: AtomicBool,
}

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

fn read_session<'a>(ptr: *const VaultSession) -> Result<&'a AtomicBool, VaultError> {
    if ptr.is_null() {
        return Err(VaultError::InvalidInput(
            "Sesi operasi tidak valid".to_string(),
        ));
    }
    Ok(unsafe { &(*ptr).cancelled })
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
pub extern "C" fn vault_session_create() -> *mut VaultSession {
    let result = catch_unwind(|| {
        Box::into_raw(Box::new(VaultSession {
            cancelled: AtomicBool::new(false),
        }))
    });
    result.unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_session_cancel(session: *const VaultSession) {
    if !session.is_null() {
        unsafe {
            (*session).cancelled.store(true, Ordering::Release);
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
        let cancel_flag = read_session(session)?;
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
        let cancel_flag = read_session(session)?;
        let input = read_path(input_path, "Path file brankas")?;
        let output = read_path(output_path, "Path file hasil")?;
        let pwd = read_password(password, password_len)?;

        crypto::decrypt_file(&input, &output, pwd.as_slice(), cancel_flag, |pct| {
            if let Some(cb) = progress_cb {
                cb(pct);
            }
        })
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
        let cancel_flag = read_session(session)?;
        let input = read_path(input_path, "Path file brankas")?;
        let pwd = read_password(password, password_len)?;

        verify::verify_file(&input, pwd.as_slice(), cancel_flag, |pct| {
            if let Some(cb) = progress_cb {
                cb(pct);
            }
        })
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
        let cancel_flag = read_session(session)?;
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