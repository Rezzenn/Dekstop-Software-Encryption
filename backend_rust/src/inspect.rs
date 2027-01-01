use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::path::Path;

use crate::error::VaultError;
use crate::format::{
    parse_chunk_header, read_full, validate_min_file_size, VaultEnvelopeV2, BASE_NONCE_LEN,
    CHUNK_HEADER_LEN, FORMAT_VERSION, FORMAT_VERSION_V2, HEADER_LEN, MAGIC,
    MAX_METADATA_CIPHER_LEN, MIN_VAULT_V2_FILE_LEN, SALT_LEN, TAG_LEN, V2_ENVELOPE_LEN,
    V2_INNER_PREFIX_LEN,
};
use crate::io_utils::validate_input_file;
use crate::kdf::KdfParams;

#[derive(Debug, Clone)]
pub struct VaultInfo {
    pub version: u8,
    pub file_size: u64,
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub kdf_params_valid: bool,
    pub has_encrypted_metadata: bool,
    pub metadata_cipher_len: u32,
    pub supports_rekey: bool,
    pub header_len: u64,
    pub payload_offset: u64,
    pub payload_size: u64,
    pub first_chunk_header_valid: bool,
}

pub fn inspect_file(input_path: &Path) -> Result<VaultInfo, VaultError> {
    validate_input_file(input_path)?;

    let mut file = File::open(input_path)?;
    let total_size = file.metadata()?.len();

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

    match prefix[4] {
        FORMAT_VERSION => inspect_v1(&mut file, total_size),
        FORMAT_VERSION_V2 => inspect_v2(&mut file, &prefix, total_size),
        other => Err(VaultError::UnsupportedVersion(other)),
    }
}

fn inspect_v1(file: &mut File, total_size: u64) -> Result<VaultInfo, VaultError> {
    validate_min_file_size(total_size)?;

    let mut rest_header = [0u8; SALT_LEN + BASE_NONCE_LEN];
    if read_full(file, &mut rest_header)? != rest_header.len() {
        return Err(VaultError::InvalidFormat(
            "Header file brankas v1 tidak lengkap".to_string(),
        ));
    }

    let payload_offset = HEADER_LEN as u64;
    let payload_size = total_size.saturating_sub(payload_offset);
    let first_chunk_header_valid = check_first_chunk(file, payload_size);
    let kdf = KdfParams::default_v1();

    Ok(VaultInfo {
        version: FORMAT_VERSION,
        file_size: total_size,
        mem_kib: kdf.mem_kib,
        iterations: kdf.iterations,
        parallelism: kdf.parallelism,
        kdf_params_valid: true,
        has_encrypted_metadata: false,
        metadata_cipher_len: 0,
        supports_rekey: false,
        header_len: payload_offset,
        payload_offset,
        payload_size,
        first_chunk_header_valid,
    })
}

fn inspect_v2(file: &mut File, prefix: &[u8; 5], total_size: u64) -> Result<VaultInfo, VaultError> {
    if total_size < MIN_VAULT_V2_FILE_LEN {
        return Err(VaultError::InvalidFormat(
            "Ukuran file terlalu kecil untuk menjadi file brankas .vault v2 yang utuh".to_string(),
        ));
    }

    let mut env_buf = [0u8; V2_ENVELOPE_LEN];
    env_buf[0..5].copy_from_slice(prefix);
    if read_full(file, &mut env_buf[5..])? != V2_ENVELOPE_LEN - 5 {
        return Err(VaultError::InvalidFormat(
            "Amplop header file brankas v2 tidak lengkap".to_string(),
        ));
    }

    let envelope = VaultEnvelopeV2::from_bytes(&env_buf)?;
    let kdf_params_valid = envelope.kdf_params.is_valid();

    let mut inner_prefix = [0u8; V2_INNER_PREFIX_LEN];
    if read_full(file, &mut inner_prefix)? != V2_INNER_PREFIX_LEN {
        return Err(VaultError::InvalidFormat(
            "Header internal file brankas v2 tidak lengkap".to_string(),
        ));
    }

    let meta_len_bytes: [u8; 4] = inner_prefix[BASE_NONCE_LEN..BASE_NONCE_LEN + 4]
        .try_into()
        .map_err(|_| VaultError::InvalidFormat("Panjang metadata tidak terbaca".to_string()))?;
    let metadata_cipher_len = u32::from_le_bytes(meta_len_bytes);
    let meta_len_usize = metadata_cipher_len as usize;
    if meta_len_usize < TAG_LEN || meta_len_usize > MAX_METADATA_CIPHER_LEN {
        return Err(VaultError::InvalidFormat(
            "Ukuran metadata terenkripsi berada di luar batas wajar".to_string(),
        ));
    }

    let payload_offset = (V2_ENVELOPE_LEN as u64)
        .saturating_add(V2_INNER_PREFIX_LEN as u64)
        .saturating_add(metadata_cipher_len as u64);
    let min_with_meta = payload_offset.saturating_add((CHUNK_HEADER_LEN + TAG_LEN) as u64);
    if total_size < min_with_meta {
        return Err(VaultError::InvalidFormat(
            "Ukuran file brankas v2 tidak mencukupi untuk metadata dan potongan data".to_string(),
        ));
    }

    file.seek(SeekFrom::Current(metadata_cipher_len as i64))?;
    let payload_size = total_size.saturating_sub(payload_offset);
    let first_chunk_header_valid = check_first_chunk(file, payload_size);

    Ok(VaultInfo {
        version: FORMAT_VERSION_V2,
        file_size: total_size,
        mem_kib: envelope.kdf_params.mem_kib,
        iterations: envelope.kdf_params.iterations,
        parallelism: envelope.kdf_params.parallelism,
        kdf_params_valid,
        has_encrypted_metadata: true,
        metadata_cipher_len,
        supports_rekey: true,
        header_len: payload_offset,
        payload_offset,
        payload_size,
        first_chunk_header_valid,
    })
}

fn check_first_chunk(file: &mut File, payload_size: u64) -> bool {
    let mut chunk_header = [0u8; CHUNK_HEADER_LEN];
    if read_full(file, &mut chunk_header).ok() != Some(CHUNK_HEADER_LEN) {
        return false;
    }

    let Ok((is_last, cipher_len)) = parse_chunk_header(&chunk_header) else {
        return false;
    };

    let frame_len = (CHUNK_HEADER_LEN as u64).saturating_add(cipher_len as u64);
    if is_last {
        frame_len == payload_size
    } else {
        frame_len < payload_size
    }
}

pub fn to_json(info: &VaultInfo) -> String {
    format!(
        "{{\"version\":{},\"file_size\":{},\"mem_kib\":{},\"iterations\":{},\"parallelism\":{},\"kdf_params_valid\":{},\"has_encrypted_metadata\":{},\"metadata_cipher_len\":{},\"supports_rekey\":{},\"header_len\":{},\"payload_offset\":{},\"payload_size\":{},\"first_chunk_header_valid\":{}}}",
        info.version,
        info.file_size,
        info.mem_kib,
        info.iterations,
        info.parallelism,
        info.kdf_params_valid,
        info.has_encrypted_metadata,
        info.metadata_cipher_len,
        info.supports_rekey,
        info.header_len,
        info.payload_offset,
        info.payload_size,
        info.first_chunk_header_valid
    )
}