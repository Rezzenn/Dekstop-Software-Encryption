use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::crypto::{derive_key, report_progress};
use crate::error::VaultError;
use crate::format::{
    parse_chunk_header, read_full, validate_min_file_size, VaultHeader, CHUNK_HEADER_LEN,
    HEADER_LEN, MAX_CHUNK_FRAME_LEN,
};
use crate::io_utils::validate_input_file;

pub fn verify_file<F>(
    input_path: &Path,
    password: &[u8],
    cancel: &AtomicBool,
    mut on_progress: F,
) -> Result<(), VaultError>
where
    F: FnMut(u8),
{
    if password.is_empty() {
        return Err(VaultError::InvalidInput(
            "Kata sandi tidak boleh kosong".to_string(),
        ));
    }
    validate_input_file(input_path)?;

    if cancel.load(Ordering::Acquire) {
        return Err(VaultError::Cancelled);
    }

    let input_file = File::open(input_path)?;
    let total_size = input_file.metadata()?.len();
    let mut reader = BufReader::with_capacity(MAX_CHUNK_FRAME_LEN, input_file);

    let header = VaultHeader::read_from(&mut reader)?;
    validate_min_file_size(total_size)?;

    let key = derive_key(password, &header.salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| VaultError::CryptoError("Panjang kunci tidak sesuai".to_string()))?;

    let mut chunk_header = [0u8; CHUNK_HEADER_LEN];
    let mut cipher_buf = vec![0u8; MAX_CHUNK_FRAME_LEN];
    let mut chunk_index: u64 = 0;
    let mut bytes_read: u64 = HEADER_LEN as u64;
    let mut last_pct: Option<u8> = None;
    let mut last_emit: Option<Instant> = None;

    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(VaultError::Cancelled);
        }

        if read_full(&mut reader, &mut chunk_header)? != CHUNK_HEADER_LEN {
            return Err(VaultError::InvalidFormat(
                "Potongan data tidak lengkap (header potongan terpotong)".to_string(),
            ));
        }

        let (is_last, cipher_len) = parse_chunk_header(&chunk_header)?;

        if read_full(&mut reader, &mut cipher_buf[..cipher_len])? != cipher_len {
            return Err(VaultError::InvalidFormat(
                "Isi potongan file terpotong sebelum selesai".to_string(),
            ));
        }

        let nonce_bytes = header.build_nonce(chunk_index);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let aad = header.build_aad(chunk_index, is_last);

        // Hasil dekripsi langsung ditimpa nol di akhir iterasi tanpa menyentuh disk.
        let _plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &cipher_buf[..cipher_len],
                        aad: &aad,
                    },
                )
                .map_err(|_| VaultError::WrongPasswordOrCorrupted)?,
        );

        bytes_read = bytes_read.saturating_add(CHUNK_HEADER_LEN as u64 + cipher_len as u64);
        report_progress(bytes_read, total_size, &mut last_pct, &mut last_emit, &mut on_progress);

        if is_last {
            break;
        }

        chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| VaultError::CryptoError("Jumlah potongan melebihi batas".to_string()))?;
    }

    let mut trailing = [0u8; 1];
    if read_full(&mut reader, &mut trailing)? != 0 {
        return Err(VaultError::InvalidFormat(
            "Ditemukan data tambahan di luar akhir brankas".to_string(),
        ));
    }

    Ok(())
}