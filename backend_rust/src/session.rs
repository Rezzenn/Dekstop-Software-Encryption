use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::VaultError;

/// Sesi operasi brankas yang aman untuk pembatalan lintas thread,
/// tetapi menolak pemakaian bersamaan oleh dua operasi pada satu handle.
/// Pemanggil FFI wajib memanggil `vault_session_free` hanya setelah seluruh
/// operasi yang memakai sesi tersebut benar-benar selesai.
pub struct VaultSession {
    cancelled: AtomicBool,
    in_use: AtomicBool,
}

pub struct OperationGuard<'a> {
    session: &'a VaultSession,
}

impl Drop for OperationGuard<'_> {
    fn drop(&mut self) {
        self.session.in_use.store(false, Ordering::Release);
    }
}

impl Default for VaultSession {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultSession {
    pub fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            in_use: AtomicBool::new(false),
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn cancel_flag(&self) -> &AtomicBool {
        &self.cancelled
    }

    pub fn try_acquire(&self) -> Result<OperationGuard<'_>, VaultError> {
        if self
            .in_use
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(VaultError::InvalidInput(
                "Sesi operasi ini sedang digunakan oleh proses lain".to_string(),
            ));
        }
        Ok(OperationGuard { session: self })
    }
}