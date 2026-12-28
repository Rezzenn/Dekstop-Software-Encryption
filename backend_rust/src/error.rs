use std::fmt;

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