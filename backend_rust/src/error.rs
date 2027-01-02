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
    DiskFull { required: u64, available: u64 },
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
            VaultError::DiskFull { .. } => STATUS_DISK_FULL,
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
        matches!(err.raw_os_error(), Some(39) | Some(112))
    }
    #[cfg(not(windows))]
    {
        matches!(err.raw_os_error(), Some(28))
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn format_io_error(err: &std::io::Error) -> String {
    #[cfg(windows)]
    {
        match err.raw_os_error() {
            Some(32) => return "File sedang digunakan oleh aplikasi lain".to_string(),
            Some(33) => return "Sebagian isi file sedang dikunci oleh proses lain".to_string(),
            Some(19) => return "Media penyimpanan berada dalam mode baca-saja".to_string(),
            Some(206) => return "Lokasi atau nama file melebihi batas panjang Windows".to_string(),
            _ => {}
        }
    }
    err.to_string()
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::InvalidInput(msg) => write!(f, "Input tidak valid: {msg}"),
            VaultError::Io(err) => write!(f, "Kesalahan file: {}", format_io_error(err)),
            VaultError::DiskFull {
                required,
                available,
            } => write!(
                f,
                "Ruang disk tidak cukup (dibutuhkan sekitar {}, tersedia {})",
                format_bytes(*required),
                format_bytes(*available)
            ),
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