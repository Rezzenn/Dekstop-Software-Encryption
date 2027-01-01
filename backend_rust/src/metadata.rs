#![allow(dead_code)]

use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::format::{
    BASE_NONCE_LEN, FORMAT_VERSION_V2, MAGIC, MAX_METADATA_CIPHER_LEN, NONCE_LEN, TAG_LEN,
    V2_META_AAD_LEN,
};
use crate::memory::LockedBytes;

pub const MAX_FILENAME_BYTES: usize = 1024;
const MIN_METADATA_PLAIN_LEN: usize = 2 + 8 + 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultMetadata {
    pub original_name: String,
    pub original_size: u64,
    pub modified_unix_secs: u64,
}

impl VaultMetadata {
    pub fn from_path(path: &Path) -> Result<Self, VaultError> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                VaultError::InvalidInput("Nama file sumber bukan teks UTF-8 yang valid".to_string())
            })?
            .to_string();
        validate_original_name(&name)?;

        let meta = fs::metadata(path)?;
        let modified_unix_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Ok(Self {
            original_name: name,
            original_size: meta.len(),
            modified_unix_secs,
        })
    }

    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        validate_original_name(&self.original_name)?;
        let name_bytes = self.original_name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| VaultError::InvalidInput("Nama file terlalu panjang".to_string()))?;

        let mut buf = Zeroizing::new(Vec::with_capacity(MIN_METADATA_PLAIN_LEN + name_bytes.len()));
        buf.extend_from_slice(&name_len.to_le_bytes());
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(&self.original_size.to_le_bytes());
        buf.extend_from_slice(&self.modified_unix_secs.to_le_bytes());
        Ok(buf)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() < MIN_METADATA_PLAIN_LEN {
            return Err(VaultError::InvalidFormat(
                "Data metadata terdekripsi terlalu pendek".to_string(),
            ));
        }

        let name_len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
        if name_len == 0 || name_len > MAX_FILENAME_BYTES {
            return Err(VaultError::InvalidFormat(
                "Panjang nama file di metadata berada di luar batas wajar".to_string(),
            ));
        }

        let expected_len = 2usize
            .checked_add(name_len)
            .and_then(|v| v.checked_add(16))
            .ok_or_else(|| VaultError::InvalidFormat("Ukuran metadata tidak valid".to_string()))?;
        if bytes.len() != expected_len {
            return Err(VaultError::InvalidFormat(
                "Panjang data metadata tidak sesuai".to_string(),
            ));
        }

        let name = String::from_utf8(bytes[2..2 + name_len].to_vec()).map_err(|_| {
            VaultError::InvalidFormat("Nama file di metadata bukan UTF-8 valid".to_string())
        })?;
        validate_original_name(&name)?;

        let size_start = 2 + name_len;
        let size_bytes: [u8; 8] = bytes[size_start..size_start + 8]
            .try_into()
            .map_err(|_| VaultError::InvalidFormat("Ukuran file di metadata rusak".to_string()))?;
        let mtime_bytes: [u8; 8] = bytes[size_start + 8..size_start + 16]
            .try_into()
            .map_err(|_| {
                VaultError::InvalidFormat("Waktu modifikasi di metadata rusak".to_string())
            })?;

        Ok(Self {
            original_name: name,
            original_size: u64::from_le_bytes(size_bytes),
            modified_unix_secs: u64::from_le_bytes(mtime_bytes),
        })
    }

    pub fn encrypt(
        &self,
        dek: &LockedBytes,
        base_nonce: &[u8; BASE_NONCE_LEN],
    ) -> Result<Vec<u8>, VaultError> {
        let plaintext = self.to_bytes()?;
        let cipher = XChaCha20Poly1305::new_from_slice(dek.as_slice())
            .map_err(|_| VaultError::CryptoError("Panjang kunci utama tidak sesuai".to_string()))?;

        let nonce_bytes = build_metadata_nonce(base_nonce);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let aad = build_metadata_aad(base_nonce);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::CryptoError("Gagal mengenkripsi metadata".to_string()))?;

        if ciphertext.len() > MAX_METADATA_CIPHER_LEN {
            return Err(VaultError::InvalidFormat(
                "Ukuran metadata terenkripsi melebihi batas".to_string(),
            ));
        }

        Ok(ciphertext)
    }

    pub fn decrypt(
        ciphertext: &[u8],
        dek: &LockedBytes,
        base_nonce: &[u8; BASE_NONCE_LEN],
    ) -> Result<Self, VaultError> {
        if ciphertext.len() < TAG_LEN || ciphertext.len() > MAX_METADATA_CIPHER_LEN {
            return Err(VaultError::InvalidFormat(
                "Ukuran metadata terenkripsi berada di luar batas wajar".to_string(),
            ));
        }

        let cipher = XChaCha20Poly1305::new_from_slice(dek.as_slice())
            .map_err(|_| VaultError::CryptoError("Panjang kunci utama tidak sesuai".to_string()))?;

        let nonce_bytes = build_metadata_nonce(base_nonce);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let aad = build_metadata_aad(base_nonce);

        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::WrongPasswordOrCorrupted)?,
        );

        Self::from_bytes(plaintext.as_slice())
    }
}

pub fn validate_original_name(name: &str) -> Result<(), VaultError> {
    if name.is_empty() || name.len() > MAX_FILENAME_BYTES {
        return Err(VaultError::InvalidInput(
            "Nama file asli tidak boleh kosong atau melebihi batas panjang".to_string(),
        ));
    }
    if name == "." || name == ".." {
        return Err(VaultError::InvalidInput(
            "Nama file asli tidak valid".to_string(),
        ));
    }
    if name
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err(VaultError::InvalidInput(
            "Nama file asli mengandung karakter path atau kontrol yang tidak diizinkan".to_string(),
        ));
    }
    Ok(())
}

// Memakai nilai indeks u64::MAX khusus metadata agar tidak pernah berbenturan
// dengan nonce potongan data (chunk_index 0..u64::MAX - 1).
fn build_metadata_nonce(base_nonce: &[u8; BASE_NONCE_LEN]) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..BASE_NONCE_LEN].copy_from_slice(base_nonce);
    nonce[BASE_NONCE_LEN..].copy_from_slice(&u64::MAX.to_le_bytes());
    nonce
}

fn build_metadata_aad(base_nonce: &[u8; BASE_NONCE_LEN]) -> [u8; V2_META_AAD_LEN] {
    let mut aad = [0u8; V2_META_AAD_LEN];
    aad[0..4].copy_from_slice(MAGIC);
    aad[4] = FORMAT_VERSION_V2;
    aad[5..9].copy_from_slice(b"META");
    aad[9..9 + BASE_NONCE_LEN].copy_from_slice(base_nonce);
    aad
}