use std::ffi::{c_char, CStr, CString};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use backend_rust::{
    vault_decrypt_file, vault_encrypt_file, vault_free_string, vault_session_cancel,
    vault_session_create, vault_session_free, VaultSession,
};

const STATUS_OK: i32 = 0;
const STATUS_CANCELLED: i32 = 2;
const STATUS_INVALID_INPUT: i32 = 10;
const STATUS_INVALID_FORMAT: i32 = 20;
const STATUS_UNSUPPORTED_VERSION: i32 = 21;
const STATUS_WRONG_PASSWORD_OR_CORRUPTED: i32 = 30;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);
static SAW_PROGRESS_100: AtomicBool = AtomicBool::new(false);
static CANCEL_TARGET: AtomicUsize = AtomicUsize::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(prefix: &str) -> Self {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rvlt_test_{prefix}_{pid}_{nanos}_{seq}"));
        fs::create_dir_all(&path).expect("Gagal membuat folder uji sementara");
        Self { path }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct SessionGuard(*mut VaultSession);

impl SessionGuard {
    fn new() -> Self {
        let ptr = vault_session_create();
        assert!(!ptr.is_null(), "vault_session_create mengembalikan pointer null");
        Self(ptr)
    }

    fn as_ptr(&self) -> *const VaultSession {
        self.0
    }

    fn cancel(&self) {
        vault_session_cancel(self.0);
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            vault_session_free(self.0);
            self.0 = std::ptr::null_mut();
        }
    }
}

struct CancelTargetGuard;

impl Drop for CancelTargetGuard {
    fn drop(&mut self) {
        CANCEL_TARGET.store(0, Ordering::Release);
    }
}

extern "C" fn track_progress_100(pct: u8) {
    if pct == 100 {
        SAW_PROGRESS_100.store(true, Ordering::Release);
    }
}

extern "C" fn cancel_on_first_progress(_pct: u8) {
    let ptr = CANCEL_TARGET.load(Ordering::Acquire) as *const VaultSession;
    if !ptr.is_null() {
        vault_session_cancel(ptr);
    }
}

fn to_cstring(path: &Path) -> CString {
    let text = path.to_str().expect("Path uji harus UTF-8 valid");
    CString::new(text).expect("Path tidak boleh berisi byte null")
}

fn read_and_free_error(err_ptr: *mut c_char) -> String {
    if err_ptr.is_null() {
        return String::new();
    }
    let msg = unsafe { CStr::from_ptr(err_ptr).to_string_lossy().into_owned() };
    vault_free_string(err_ptr);
    msg
}

fn run_encrypt(
    session: *const VaultSession,
    input: &Path,
    output: &Path,
    password: &[u8],
    cb: Option<extern "C" fn(u8)>,
) -> (i32, String) {
    let c_in = to_cstring(input);
    let c_out = to_cstring(output);
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    let pwd_ptr = if password.is_empty() {
        std::ptr::null()
    } else {
        password.as_ptr()
    };

    let code = vault_encrypt_file(
        session,
        c_in.as_ptr(),
        c_out.as_ptr(),
        pwd_ptr,
        password.len(),
        cb,
        &mut err_ptr,
    );
    (code, read_and_free_error(err_ptr))
}

fn run_decrypt(
    session: *const VaultSession,
    input: &Path,
    output: &Path,
    password: &[u8],
    cb: Option<extern "C" fn(u8)>,
) -> (i32, String) {
    let c_in = to_cstring(input);
    let c_out = to_cstring(output);
    let mut err_ptr: *mut c_char = std::ptr::null_mut();
    let pwd_ptr = if password.is_empty() {
        std::ptr::null()
    } else {
        password.as_ptr()
    };

    let code = vault_decrypt_file(
        session,
        c_in.as_ptr(),
        c_out.as_ptr(),
        pwd_ptr,
        password.len(),
        cb,
        &mut err_ptr,
    );
    (code, read_and_free_error(err_ptr))
}

fn temp_file_for(path: &Path) -> PathBuf {
    let mut temp = path.as_os_str().to_os_string();
    temp.push(".vaulttmp");
    PathBuf::from(temp)
}

#[test]
fn roundtrip_empty_file() {
    let dir = TestDir::new("empty");
    let src = dir.file("kosong.txt");
    let vault = dir.file("kosong.txt.vault");
    let out = dir.file("kosong_out.txt");
    fs::write(&src, []).unwrap();

    let session = SessionGuard::new();
    let (enc_code, enc_err) = run_encrypt(session.as_ptr(), &src, &vault, b"SandiKuat123!", None);
    assert_eq!(enc_code, STATUS_OK, "Enkripsi gagal: {enc_err}");
    assert!(vault.exists());
    assert!(!temp_file_for(&vault).exists());

    let (dec_code, dec_err) = run_decrypt(session.as_ptr(), &vault, &out, b"SandiKuat123!", None);
    assert_eq!(dec_code, STATUS_OK, "Dekripsi gagal: {dec_err}");
    assert_eq!(fs::read(&out).unwrap(), Vec::<u8>::new());
    assert!(!temp_file_for(&out).exists());
}

#[test]
fn roundtrip_exact_and_multi_chunk_files() {
    let dir = TestDir::new("chunks");
    let sizes = [1usize, 64 * 1024, (64 * 1024 * 2) + 123];
    let session = SessionGuard::new();

    for (idx, size) in sizes.iter().enumerate() {
        let data: Vec<u8> = (0..*size).map(|i| ((i * 31 + idx) % 251) as u8).collect();
        let src = dir.file(&format!("uji_{idx}.bin"));
        let vault = dir.file(&format!("uji_{idx}.bin.vault"));
        let out = dir.file(&format!("uji_{idx}_out.bin"));
        fs::write(&src, &data).unwrap();

        let (enc_code, enc_err) = run_encrypt(session.as_ptr(), &src, &vault, b"SandiChunk!99", None);
        assert_eq!(enc_code, STATUS_OK, "Enkripsi ukuran {size} gagal: {enc_err}");

        let (dec_code, dec_err) = run_decrypt(session.as_ptr(), &vault, &out, b"SandiChunk!99", None);
        assert_eq!(dec_code, STATUS_OK, "Dekripsi ukuran {size} gagal: {dec_err}");
        assert_eq!(fs::read(&out).unwrap(), data, "Isi hasil tidak cocok untuk ukuran {size}");
    }
}

#[test]
fn roundtrip_utf8_filename_with_spaces() {
    let dir = TestDir::new("utf8");
    let src = dir.file("foto liburan é 2026.bin");
    let vault = dir.file("foto liburan é 2026.bin.vault");
    let out = dir.file("hasil liburan é 2026.bin");
    let data = b"isi dokumen percobaan dengan spasi dan karakter utf8".to_vec();
    fs::write(&src, &data).unwrap();

    let session = SessionGuard::new();
    let (enc_code, enc_err) = run_encrypt(session.as_ptr(), &src, &vault, "SandiRahasia🔑".as_bytes(), None);
    assert_eq!(enc_code, STATUS_OK, "Enkripsi gagal: {enc_err}");

    let (dec_code, dec_err) = run_decrypt(session.as_ptr(), &vault, &out, "SandiRahasia🔑".as_bytes(), None);
    assert_eq!(dec_code, STATUS_OK, "Dekripsi gagal: {dec_err}");
    assert_eq!(fs::read(&out).unwrap(), data);
}

#[test]
fn encrypt_emits_100_percent_progress() {
    let dir = TestDir::new("progress");
    let src = dir.file("progres.bin");
    let vault = dir.file("progres.bin.vault");
    fs::write(&src, vec![0xABu8; 64 * 1024 + 10]).unwrap();

    SAW_PROGRESS_100.store(false, Ordering::Release);
    let session = SessionGuard::new();
    let (code, err) = run_encrypt(
        session.as_ptr(),
        &src,
        &vault,
        b"SandiProgres!",
        Some(track_progress_100),
    );
    assert_eq!(code, STATUS_OK, "Enkripsi gagal: {err}");
    assert!(SAW_PROGRESS_100.load(Ordering::Acquire), "Callback 100% tidak terpanggil");
}

#[test]
fn wrong_password_fails_and_cleans_temp() {
    let dir = TestDir::new("wrongpwd");
    let src = dir.file("rahasia.txt");
    let vault = dir.file("rahasia.txt.vault");
    let out = dir.file("rahasia_out.txt");
    fs::write(&src, b"data penting").unwrap();

    let session = SessionGuard::new();
    let (enc_code, enc_err) = run_encrypt(session.as_ptr(), &src, &vault, b"Benar123!", None);
    assert_eq!(enc_code, STATUS_OK, "Enkripsi gagal: {enc_err}");

    let (dec_code, dec_err) = run_decrypt(session.as_ptr(), &vault, &out, b"Salah123!", None);
    assert_eq!(dec_code, STATUS_WRONG_PASSWORD_OR_CORRUPTED);
    assert!(!dec_err.is_empty());
    assert!(!out.exists());
    assert!(!temp_file_for(&out).exists());
}

#[test]
fn tampered_ciphertext_fails_and_cleans_temp() {
    let dir = TestDir::new("tampered");
    let src = dir.file("asli.bin");
    let vault = dir.file("asli.bin.vault");
    let out = dir.file("hasil.bin");
    fs::write(&src, vec![0x33u8; 64 * 1024 + 50]).unwrap();

    let session = SessionGuard::new();
    let (enc_code, enc_err) = run_encrypt(session.as_ptr(), &src, &vault, b"SandiAsli!", None);
    assert_eq!(enc_code, STATUS_OK, "Enkripsi gagal: {enc_err}");

    let mut bytes = fs::read(&vault).unwrap();
    let last_idx = bytes.len() - 1;
    bytes[last_idx] ^= 0x01;
    fs::write(&vault, bytes).unwrap();

    let (dec_code, _) = run_decrypt(session.as_ptr(), &vault, &out, b"SandiAsli!", None);
    assert_eq!(dec_code, STATUS_WRONG_PASSWORD_OR_CORRUPTED);
    assert!(!out.exists());
    assert!(!temp_file_for(&out).exists());
}

#[test]
fn tampered_magic_and_version_rejected() {
    let dir = TestDir::new("header");
    let src = dir.file("hdr.bin");
    let vault = dir.file("hdr.bin.vault");
    let bad_magic = dir.file("bad_magic.vault");
    let bad_version = dir.file("bad_version.vault");
    let out = dir.file("hdr_out.bin");
    fs::write(&src, b"uji header").unwrap();

    let session = SessionGuard::new();
    let (enc_code, enc_err) = run_encrypt(session.as_ptr(), &src, &vault, b"SandiHdr!", None);
    assert_eq!(enc_code, STATUS_OK, "Enkripsi gagal: {enc_err}");

    let original = fs::read(&vault).unwrap();

    let mut magic_bytes = original.clone();
    magic_bytes[0] ^= 0xFF;
    fs::write(&bad_magic, magic_bytes).unwrap();
    let (code_magic, _) = run_decrypt(session.as_ptr(), &bad_magic, &out, b"SandiHdr!", None);
    assert_eq!(code_magic, STATUS_INVALID_FORMAT);
    assert!(!out.exists());

    let mut version_bytes = original;
    version_bytes[4] = 99;
    fs::write(&bad_version, version_bytes).unwrap();
    let (code_version, _) = run_decrypt(session.as_ptr(), &bad_version, &out, b"SandiHdr!", None);
    assert_eq!(code_version, STATUS_UNSUPPORTED_VERSION);
    assert!(!out.exists());
}

#[test]
fn truncated_vault_rejected_and_cleans_temp() {
    let dir = TestDir::new("truncated");
    let src = dir.file("utuh.bin");
    let vault = dir.file("utuh.bin.vault");
    let out = dir.file("potong_out.bin");
    fs::write(&src, vec![0x77u8; 64 * 1024 * 2 + 50]).unwrap();

    let session = SessionGuard::new();
    let (enc_code, enc_err) = run_encrypt(session.as_ptr(), &src, &vault, b"SandiUtuh!", None);
    assert_eq!(enc_code, STATUS_OK, "Enkripsi gagal: {enc_err}");

    let mut bytes = fs::read(&vault).unwrap();
    bytes.truncate(bytes.len() - 10);
    fs::write(&vault, bytes).unwrap();

    let (dec_code, _) = run_decrypt(session.as_ptr(), &vault, &out, b"SandiUtuh!", None);
    assert_eq!(dec_code, STATUS_INVALID_FORMAT);
    assert!(!out.exists());
    assert!(!temp_file_for(&out).exists());
}

#[test]
fn trailing_bytes_rejected_and_cleans_temp() {
    let dir = TestDir::new("trailing");
    let src = dir.file("ekor.bin");
    let vault = dir.file("ekor.bin.vault");
    let out = dir.file("ekor_out.bin");
    fs::write(&src, b"data normal sebelum ditambah byte ekor").unwrap();

    let session = SessionGuard::new();
    let (enc_code, enc_err) = run_encrypt(session.as_ptr(), &src, &vault, b"SandiEkor!", None);
    assert_eq!(enc_code, STATUS_OK, "Enkripsi gagal: {enc_err}");

    let mut bytes = fs::read(&vault).unwrap();
    bytes.push(0x00);
    fs::write(&vault, bytes).unwrap();

    let (dec_code, _) = run_decrypt(session.as_ptr(), &vault, &out, b"SandiEkor!", None);
    assert_eq!(dec_code, STATUS_INVALID_FORMAT);
    assert!(!out.exists());
    assert!(!temp_file_for(&out).exists());
}

#[test]
fn pre_cancel_returns_cancelled() {
    let dir = TestDir::new("precancel");
    let src = dir.file("batal.bin");
    let vault = dir.file("batal.bin.vault");
    fs::write(&src, b"data tidak jadi dikunci").unwrap();

    let session = SessionGuard::new();
    session.cancel();

    let (code, _) = run_encrypt(session.as_ptr(), &src, &vault, b"SandiBatal!", None);
    assert_eq!(code, STATUS_CANCELLED);
    assert!(!vault.exists());
    assert!(!temp_file_for(&vault).exists());
}

#[test]
fn mid_stream_cancel_cleans_temp_file() {
    let dir = TestDir::new("midcancel");
    let src = dir.file("besar.bin");
    let vault = dir.file("besar.bin.vault");
    fs::write(&src, vec![0x5Au8; 64 * 1024 * 16]).unwrap();

    let session = SessionGuard::new();
    CANCEL_TARGET.store(session.as_ptr() as usize, Ordering::Release);
    let _guard = CancelTargetGuard;

    let (code, err) = run_encrypt(
        session.as_ptr(),
        &src,
        &vault,
        b"SandiBatalTengah!",
        Some(cancel_on_first_progress),
    );
    assert_eq!(code, STATUS_CANCELLED, "Status tidak sesuai, pesan: {err}");
    assert!(!vault.exists());
    assert!(!temp_file_for(&vault).exists());
}

#[test]
fn invalid_inputs_rejected() {
    let dir = TestDir::new("invalid");
    let src = dir.file("ada.bin");
    let missing = dir.file("tidak_ada.bin");
    let vault = dir.file("keluar.vault");
    fs::write(&src, b"uji input").unwrap();

    let session = SessionGuard::new();

    let (c_null, _) = run_encrypt(std::ptr::null(), &src, &vault, b"Sandi!", None);
    assert_eq!(c_null, STATUS_INVALID_INPUT);

    let (c_empty_pwd, _) = run_encrypt(session.as_ptr(), &src, &vault, b"", None);
    assert_eq!(c_empty_pwd, STATUS_INVALID_INPUT);

    let (c_same, _) = run_encrypt(session.as_ptr(), &src, &src, b"Sandi!", None);
    assert_eq!(c_same, STATUS_INVALID_INPUT);

    let (c_missing, _) = run_encrypt(session.as_ptr(), &missing, &vault, b"Sandi!", None);
    assert_eq!(c_missing, STATUS_INVALID_INPUT);
}