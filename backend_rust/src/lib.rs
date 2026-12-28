mod crypto;
mod error;
mod format;

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use crate::error::VaultError;

static CANCEL_FLAG: AtomicBool = AtomicBool::new(false);

const STATUS_OK: i32 = 0;
const STATUS_ERR: i32 = 1;
const STATUS_CANCELLED: i32 = 2;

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

fn read_password(ptr: *const u8, len: usize) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if ptr.is_null() || len == 0 {
        return Err(VaultError::InvalidInput(
            "Kata sandi tidak boleh kosong".to_string(),
        ));
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    Ok(Zeroizing::new(bytes.to_vec()))
}

fn execute_ffi<F>(error_out: *mut *mut c_char, action: F) -> i32
where
    F: FnOnce() -> Result<(), VaultError>,
{
    clear_error(error_out);
    CANCEL_FLAG.store(false, Ordering::Release);

    let outcome = catch_unwind(AssertUnwindSafe(action));
    match outcome {
        Ok(Ok(())) => STATUS_OK,
        Ok(Err(VaultError::Cancelled)) => {
            write_error(error_out, &VaultError::Cancelled.to_string());
            STATUS_CANCELLED
        }
        Ok(Err(err)) => {
            write_error(error_out, &err.to_string());
            STATUS_ERR
        }
        Err(_) => {
            write_error(error_out, "Terjadi kesalahan internal di backend Rust");
            STATUS_ERR
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_cancel() {
    CANCEL_FLAG.store(true, Ordering::Release);
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_encrypt_file(
    input_path: *const c_char,
    output_path: *const c_char,
    password: *const u8,
    password_len: usize,
    progress_cb: Option<extern "C" fn(u8)>,
    error_out: *mut *mut c_char,
) -> i32 {
    execute_ffi(error_out, || {
        let input = read_path(input_path, "Path file sumber")?;
        let output = read_path(output_path, "Path file tujuan")?;
        let pwd = read_password(password, password_len)?;

        crypto::encrypt_file(&input, &output, pwd.as_slice(), &CANCEL_FLAG, |pct| {
            if let Some(cb) = progress_cb {
                cb(pct);
            }
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn vault_decrypt_file(
    input_path: *const c_char,
    output_path: *const c_char,
    password: *const u8,
    password_len: usize,
    progress_cb: Option<extern "C" fn(u8)>,
    error_out: *mut *mut c_char,
) -> i32 {
    execute_ffi(error_out, || {
        let input = read_path(input_path, "Path file brankas")?;
        let output = read_path(output_path, "Path file hasil")?;
        let pwd = read_password(password, password_len)?;

        crypto::decrypt_file(&input, &output, pwd.as_slice(), &CANCEL_FLAG, |pct| {
            if let Some(cb) = progress_cb {
                cb(pct);
            }
        })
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