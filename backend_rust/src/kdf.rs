use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::VaultError;
use crate::format::SALT_LEN;
use crate::memory::LockedBytes;

pub const KEY_LEN: usize = 32;

pub const DEFAULT_MEM_KIB: u32 = 65_536;
pub const DEFAULT_ITERATIONS: u32 = 3;
pub const DEFAULT_PARALLELISM: u32 = 1;

pub const MIN_MEM_KIB: u32 = 8 * 1024;
pub const MAX_MEM_KIB: u32 = 1024 * 1024;
pub const MIN_ITERATIONS: u32 = 1;
pub const MAX_ITERATIONS: u32 = 64;
pub const MIN_PARALLELISM: u32 = 1;
pub const MAX_PARALLELISM: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    pub const fn default_v1() -> Self {
        Self {
            mem_kib: DEFAULT_MEM_KIB,
            iterations: DEFAULT_ITERATIONS,
            parallelism: DEFAULT_PARALLELISM,
        }
    }

    pub const fn default_v2() -> Self {
        Self {
            mem_kib: DEFAULT_MEM_KIB,
            iterations: DEFAULT_ITERATIONS,
            parallelism: DEFAULT_PARALLELISM,
        }
    }

    pub fn is_valid(&self) -> bool {
        validate_params(self).is_ok()
    }
}

pub fn validate_params(params: &KdfParams) -> Result<(), VaultError> {
    if params.parallelism < MIN_PARALLELISM || params.parallelism > MAX_PARALLELISM {
        return Err(VaultError::InvalidFormat(format!(
            "Parameter paralelisme Argon2id ({}) berada di luar batas aman ({MIN_PARALLELISM}-{MAX_PARALLELISM})",
            params.parallelism
        )));
    }
    if params.iterations < MIN_ITERATIONS || params.iterations > MAX_ITERATIONS {
        return Err(VaultError::InvalidFormat(format!(
            "Parameter iterasi Argon2id ({}) berada di luar batas aman ({MIN_ITERATIONS}-{MAX_ITERATIONS})",
            params.iterations
        )));
    }
    if params.mem_kib < MIN_MEM_KIB || params.mem_kib > MAX_MEM_KIB {
        return Err(VaultError::InvalidFormat(format!(
            "Parameter memori Argon2id ({} KiB) berada di luar batas aman ({MIN_MEM_KIB}-{MAX_MEM_KIB} KiB)",
            params.mem_kib
        )));
    }

    // Argon2 mensyaratkan m_cost minimal 8 * p_cost.
    let min_for_lanes = params.parallelism.saturating_mul(8);
    if params.mem_kib < min_for_lanes {
        return Err(VaultError::InvalidFormat(
            "Parameter memori Argon2id terlalu kecil untuk jumlah jalur paralel".to_string(),
        ));
    }

    Ok(())
}

pub fn derive_key(password: &[u8], salt: &[u8; SALT_LEN]) -> Result<LockedBytes, VaultError> {
    let params = KdfParams::default_v1();
    derive_key_with_params(password, salt, &params)
}

pub fn derive_key_with_params(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<LockedBytes, VaultError> {
    if password.is_empty() {
        return Err(VaultError::InvalidInput(
            "Kata sandi tidak boleh kosong".to_string(),
        ));
    }
    validate_params(params)?;

    let argon_params = Params::new(
        params.mem_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| VaultError::CryptoError(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut key = LockedBytes::zeroed(KEY_LEN)?;
    argon2
        .hash_password_into(password, salt, key.as_mut_slice())
        .map_err(|e| VaultError::CryptoError(e.to_string()))?;
    Ok(key)
}