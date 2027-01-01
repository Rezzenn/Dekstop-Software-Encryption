use std::io::{Read, Write};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::kdf::KdfParams;
use crate::memory::LockedBytes;

pub const MAGIC: &[u8; 4] = b"RVLT";
pub const FORMAT_VERSION: u8 = 1;
pub const SALT_LEN: usize = 16;
pub const BASE_NONCE_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const CHUNK_SIZE: usize = 64 * 1024;
pub const HEADER_LEN: usize = 4 + 1 + SALT_LEN + BASE_NONCE_LEN;
pub const CHUNK_HEADER_LEN: usize = 1 + 4;
pub const MAX_CHUNK_FRAME_LEN: usize = CHUNK_SIZE + TAG_LEN;
pub const MIN_VAULT_FILE_LEN: u64 = (HEADER_LEN + CHUNK_HEADER_LEN + TAG_LEN) as u64;
pub const AAD_LEN: usize = HEADER_LEN + 8 + 1;

pub const FORMAT_VERSION_V2: u8 = 2;
pub const DEK_LEN: usize = 32;
pub const WRAPPED_DEK_LEN: usize = DEK_LEN + TAG_LEN;
pub const V2_KDF_PARAMS_LEN: usize = 12;
pub const V2_WRAP_AAD_LEN: usize = 4 + 1 + V2_KDF_PARAMS_LEN + SALT_LEN + NONCE_LEN;
pub const V2_ENVELOPE_LEN: usize = V2_WRAP_AAD_LEN + WRAPPED_DEK_LEN;
pub const V2_INNER_PREFIX_LEN: usize = BASE_NONCE_LEN + 4;
pub const MAX_METADATA_CIPHER_LEN: usize = 16 * 1024;
pub const MIN_VAULT_V2_FILE_LEN: u64 =
    (V2_ENVELOPE_LEN + V2_INNER_PREFIX_LEN + TAG_LEN + CHUNK_HEADER_LEN + TAG_LEN) as u64;
#[allow(dead_code)]
pub const V2_META_AAD_LEN: usize = 4 + 1 + 4 + BASE_NONCE_LEN;

pub struct VaultHeader {
    pub salt: [u8; SALT_LEN],
    pub base_nonce: [u8; BASE_NONCE_LEN],
}

impl VaultHeader {
    pub fn write_to(&self, writer: &mut impl Write) -> Result<(), VaultError> {
        let mut header_buf = [0u8; HEADER_LEN];
        header_buf[0..4].copy_from_slice(MAGIC);
        header_buf[4] = FORMAT_VERSION;
        header_buf[5..5 + SALT_LEN].copy_from_slice(&self.salt);
        header_buf[5 + SALT_LEN..HEADER_LEN].copy_from_slice(&self.base_nonce);
        writer.write_all(&header_buf)?;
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

pub struct VaultEnvelopeV2 {
    pub kdf_params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub wrap_nonce: [u8; NONCE_LEN],
    pub wrapped_dek: [u8; WRAPPED_DEK_LEN],
}

impl VaultEnvelopeV2 {
    pub fn from_bytes(buf: &[u8; V2_ENVELOPE_LEN]) -> Result<Self, VaultError> {
        if &buf[0..4] != MAGIC {
            return Err(VaultError::InvalidFormat(
                "File ini bukan file brankas .vault yang dikenali".to_string(),
            ));
        }
        if buf[4] != FORMAT_VERSION_V2 {
            return Err(VaultError::UnsupportedVersion(buf[4]));
        }

        let mem_kib = u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]);
        let iterations = u32::from_le_bytes([buf[9], buf[10], buf[11], buf[12]]);
        let parallelism = u32::from_le_bytes([buf[13], buf[14], buf[15], buf[16]]);

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&buf[17..33]);

        let mut wrap_nonce = [0u8; NONCE_LEN];
        wrap_nonce.copy_from_slice(&buf[33..57]);

        let mut wrapped_dek = [0u8; WRAPPED_DEK_LEN];
        wrapped_dek.copy_from_slice(&buf[57..105]);

        Ok(Self {
            kdf_params: KdfParams {
                mem_kib,
                iterations,
                parallelism,
            },
            salt,
            wrap_nonce,
            wrapped_dek,
        })
    }

    pub fn to_bytes(&self) -> [u8; V2_ENVELOPE_LEN] {
        let mut buf = [0u8; V2_ENVELOPE_LEN];
        buf[0..4].copy_from_slice(MAGIC);
        buf[4] = FORMAT_VERSION_V2;
        buf[5..9].copy_from_slice(&self.kdf_params.mem_kib.to_le_bytes());
        buf[9..13].copy_from_slice(&self.kdf_params.iterations.to_le_bytes());
        buf[13..17].copy_from_slice(&self.kdf_params.parallelism.to_le_bytes());
        buf[17..33].copy_from_slice(&self.salt);
        buf[33..57].copy_from_slice(&self.wrap_nonce);
        buf[57..105].copy_from_slice(&self.wrapped_dek);
        buf
    }

    pub fn build_wrap_aad(&self) -> [u8; V2_WRAP_AAD_LEN] {
        let mut aad = [0u8; V2_WRAP_AAD_LEN];
        aad[0..4].copy_from_slice(MAGIC);
        aad[4] = FORMAT_VERSION_V2;
        aad[5..9].copy_from_slice(&self.kdf_params.mem_kib.to_le_bytes());
        aad[9..13].copy_from_slice(&self.kdf_params.iterations.to_le_bytes());
        aad[13..17].copy_from_slice(&self.kdf_params.parallelism.to_le_bytes());
        aad[17..33].copy_from_slice(&self.salt);
        aad[33..57].copy_from_slice(&self.wrap_nonce);
        aad
    }

    pub fn seal_dek(
        dek: &LockedBytes,
        kek: &LockedBytes,
        kdf_params: KdfParams,
        salt: [u8; SALT_LEN],
        wrap_nonce: [u8; NONCE_LEN],
    ) -> Result<Self, VaultError> {
        if dek.as_slice().len() != DEK_LEN {
            return Err(VaultError::CryptoError(
                "Panjang kunci utama tidak sesuai".to_string(),
            ));
        }

        let mut env = Self {
            kdf_params,
            salt,
            wrap_nonce,
            wrapped_dek: [0u8; WRAPPED_DEK_LEN],
        };

        let cipher = XChaCha20Poly1305::new_from_slice(kek.as_slice()).map_err(|_| {
            VaultError::CryptoError("Panjang kunci pembungkus tidak sesuai".to_string())
        })?;
        let nonce = XNonce::from_slice(&env.wrap_nonce);
        let aad = env.build_wrap_aad();

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: dek.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::CryptoError("Gagal membungkus kunci utama".to_string()))?;

        env.wrapped_dek = ciphertext.try_into().map_err(|_| {
            VaultError::CryptoError("Ukuran kunci terbungkus tidak sesuai".to_string())
        })?;
        Ok(env)
    }

    pub fn unwrap_dek(&self, kek: &LockedBytes) -> Result<LockedBytes, VaultError> {
        let cipher = XChaCha20Poly1305::new_from_slice(kek.as_slice()).map_err(|_| {
            VaultError::CryptoError("Panjang kunci pembungkus tidak sesuai".to_string())
        })?;
        let nonce = XNonce::from_slice(&self.wrap_nonce);
        let aad = self.build_wrap_aad();

        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &self.wrapped_dek,
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::WrongPasswordOrCorrupted)?,
        );

        if plaintext.len() != DEK_LEN {
            return Err(VaultError::WrongPasswordOrCorrupted);
        }

        LockedBytes::from_slice(plaintext.as_slice())
    }
}

pub fn validate_min_file_size(total_size: u64) -> Result<(), VaultError> {
    if total_size < MIN_VAULT_FILE_LEN {
        return Err(VaultError::InvalidFormat(
            "Ukuran file terlalu kecil untuk menjadi file brankas .vault yang utuh".to_string(),
        ));
    }
    Ok(())
}

pub fn parse_chunk_header(header: &[u8; CHUNK_HEADER_LEN]) -> Result<(bool, usize), VaultError> {
    let flag = header[0];
    if flag > 1 {
        return Err(VaultError::InvalidFormat(
            "Nilai penanda potongan tidak valid".to_string(),
        ));
    }

    let len_bytes = [header[1], header[2], header[3], header[4]];
    let cipher_len = u32::from_le_bytes(len_bytes) as usize;
    if cipher_len < TAG_LEN || cipher_len > MAX_CHUNK_FRAME_LEN {
        return Err(VaultError::InvalidFormat(
            "Ukuran potongan berada di luar batas wajar".to_string(),
        ));
    }

    Ok((flag == 1, cipher_len))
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