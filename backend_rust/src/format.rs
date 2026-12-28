use std::io::{Read, Write};

use crate::error::VaultError;

pub const MAGIC: &[u8; 4] = b"RVLT";
pub const FORMAT_VERSION: u8 = 1;
pub const SALT_LEN: usize = 16;
pub const BASE_NONCE_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const CHUNK_SIZE: usize = 64 * 1024;
pub const AAD_LEN: usize = 4 + 1 + SALT_LEN + BASE_NONCE_LEN + 8 + 1;

pub struct VaultHeader {
    pub salt: [u8; SALT_LEN],
    pub base_nonce: [u8; BASE_NONCE_LEN],
}

impl VaultHeader {
    pub fn write_to(&self, writer: &mut impl Write) -> Result<(), VaultError> {
        writer.write_all(MAGIC)?;
        writer.write_all(&[FORMAT_VERSION])?;
        writer.write_all(&self.salt)?;
        writer.write_all(&self.base_nonce)?;
        Ok(())
    }

    pub fn read_from(reader: &mut impl Read) -> Result<Self, VaultError> {
        let mut magic = [0u8; 4];
        if read_full(reader, &mut magic)? != magic.len() {
            return Err(VaultError::InvalidFormat(
                "Header file terlalu pendek atau kosong".to_string(),
            ));
        }
        if &magic != MAGIC {
            return Err(VaultError::InvalidFormat(
                "File ini bukan file brankas .vault yang dikenali".to_string(),
            ));
        }

        let mut version = [0u8; 1];
        if read_full(reader, &mut version)? != 1 {
            return Err(VaultError::InvalidFormat(
                "Byte versi format tidak ditemukan".to_string(),
            ));
        }
        if version[0] != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion(version[0]));
        }

        let mut salt = [0u8; SALT_LEN];
        if read_full(reader, &mut salt)? != SALT_LEN {
            return Err(VaultError::InvalidFormat(
                "Data salt tidak lengkap".to_string(),
            ));
        }

        let mut base_nonce = [0u8; BASE_NONCE_LEN];
        if read_full(reader, &mut base_nonce)? != BASE_NONCE_LEN {
            return Err(VaultError::InvalidFormat(
                "Data nonce dasar tidak lengkap".to_string(),
            ));
        }

        Ok(Self { salt, base_nonce })
    }

    pub fn build_nonce(&self, chunk_index: u64) -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[..BASE_NONCE_LEN].copy_from_slice(&self.base_nonce);
        nonce[BASE_NONCE_LEN..].copy_from_slice(&chunk_index.to_le_bytes());
        nonce
    }

    pub fn build_aad(&self, chunk_index: u64, is_last: bool) -> [u8; AAD_LEN] {
        let mut aad = [0u8; AAD_LEN];
        let mut pos = 0;

        aad[pos..pos + 4].copy_from_slice(MAGIC);
        pos += 4;
        aad[pos] = FORMAT_VERSION;
        pos += 1;
        aad[pos..pos + SALT_LEN].copy_from_slice(&self.salt);
        pos += SALT_LEN;
        aad[pos..pos + BASE_NONCE_LEN].copy_from_slice(&self.base_nonce);
        pos += BASE_NONCE_LEN;
        aad[pos..pos + 8].copy_from_slice(&chunk_index.to_le_bytes());
        pos += 8;
        aad[pos] = if is_last { 1 } else { 0 };

        aad
    }
}

pub fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize, VaultError> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(VaultError::Io(e)),
        }
    }
    Ok(total)
}