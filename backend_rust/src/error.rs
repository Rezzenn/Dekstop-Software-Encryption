use std::fmt;
use std::io::ErrorKind;

pub const STATUS_OK: i32 = 0;
pub const STATUS_CANCELLED: i32 = 2;
pub const STATUS_INVALID_INPUT: i32 = 10;
pub const STATUS_FILE_NOT_FOUND: i32 = 11;
pub const STATUS_ACCESS_DENIED: i32 = 12;
pub const STATUS_DISK_FULL: i32 = 13;
pub const STATUS_IO_ERROR: i32 = 14;
pub const STATUS_INVALID_FORMAT: i32 = 20;
pub const STATUS_UNSUPPORTED_VERSION: i32 = 21;
pub const STATUS_WRONG_PASSWORD_OR_CORRUPTED: i32 = 30;
pub const STATUS_CRYPTO_ERROR: i32 = 40;
pub const STATUS_INTERNAL_PANIC: i32 = 99;

#[derive(Debug)]
pub enum VaultError {
    InvalidInput(String),
    Io(std::io::Error),
    InvalidFormat(String),
    UnsupportedVersion(u8),
    CryptoError(String),
    WrongPasswordOrCorrupted,
    Cancelled,
}

impl VaultError {
    pub fn status_code(&self) -> i32 {
        match self {
            VaultError::InvalidInput(_) => STATUS_INVALID_INPUT,
            VaultError::Io(err) => match err.kind() {
                ErrorKind::NotFound => STATUS_FILE_NOT_FOUND,
                ErrorKind::PermissionDenied => STATUS_ACCESS_DENIED,
                _ if is_disk_full_error(err) => STATUS_DISK_FULL,
                _ => STATUS_IO_ERROR,
            },
            VaultError::InvalidFormat(_) => STATUS_INVALID_FORMAT,
            VaultError::UnsupportedVersion(_) => STATUS_UNSUPPORTED_VERSION,
            VaultError::CryptoError(_) => STATUS_CRYPTO_ERROR,
            VaultError::WrongPasswordOrCorrupted => STATUS_WRONG_PASSWORD_OR_CORRUPTED,
            VaultError::Cancelled => STATUS_CANCELLED,
        }
    }
}

fn is_disk_full_error(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        // ERROR_HANDLE_DISK_FULL (39) dan ERROR_DISK_FULL (112)
        matches!(err.raw_os_error(), Some(39) | Some(112))
    }
    #[cfg(not(windows))]
    {
        // ENOSPC (28)
        matches!(err.raw_os_error(), Some(28))
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::InvalidInput(msg) => write!(f, "Input tidak valid: {msg}"),
            VaultError::Io(err) => write!(f, "Kesalahan file: {err}"),
            VaultError::InvalidFormat(msg) => write!(f, "Format brankas tidak valid: {msg}"),
            VaultError::UnsupportedVersion(v) => {
                write!(f, "Versi format brankas ({v}) tidak didukung")
            }
            VaultError::CryptoError(msg) => write!(f, "Kesalahan kriptografi: {msg}"),
            VaultError::WrongPasswordOrCorrupted => {
                write!(f, "Kata sandi salah atau file brankas rusak/dimodifikasi")
            }
            VaultError::Cancelled => write!(f, "Proses dibatalkan oleh pengguna"),
        }
    }
}

impl From<std::io::Error> for VaultError {
    fn from(err: std::io::Error) -> Self {
        VaultError::Io(err)
    }
}