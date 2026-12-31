#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::slice;

    use zeroize::Zeroize;

    use crate::error::VaultError;

    const MEM_COMMIT: u32 = 0x0000_1000;
    const MEM_RESERVE: u32 = 0x0000_2000;
    const MEM_RELEASE: u32 = 0x0000_8000;
    const PAGE_READWRITE: u32 = 0x04;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(
            lp_address: *mut c_void,
            dw_size: usize,
            fl_allocation_type: u32,
            fl_protect: u32,
        ) -> *mut c_void;
        fn VirtualFree(lp_address: *mut c_void, dw_size: usize, dw_free_type: u32) -> i32;
        fn VirtualLock(lp_address: *mut c_void, dw_size: usize) -> i32;
        fn VirtualUnlock(lp_address: *mut c_void, dw_size: usize) -> i32;
    }

    pub struct LockedBytes {
        ptr: *mut u8,
        len: usize,
        locked: bool,
    }

    impl LockedBytes {
        pub fn zeroed(len: usize) -> Result<Self, VaultError> {
            if len == 0 {
                return Ok(Self {
                    ptr: std::ptr::null_mut(),
                    len: 0,
                    locked: false,
                });
            }

            let raw = unsafe {
                VirtualAlloc(
                    std::ptr::null_mut(),
                    len,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            if raw.is_null() {
                return Err(VaultError::CryptoError(
                    "Gagal mengalokasikan memori aman di sistem operasi".to_string(),
                ));
            }

            // Jika batas kuota working set tercapai, fallback tanpa menghentikan proses;
            // data tetap ditimpa nol saat Drop dipanggil.
            let locked = unsafe { VirtualLock(raw, len) != 0 };

            Ok(Self {
                ptr: raw.cast::<u8>(),
                len,
                locked,
            })
        }

        pub fn from_slice(src: &[u8]) -> Result<Self, VaultError> {
            let mut buf = Self::zeroed(src.len())?;
            if !src.is_empty() {
                buf.as_mut_slice().copy_from_slice(src);
            }
            Ok(buf)
        }

        pub fn as_slice(&self) -> &[u8] {
            if self.len == 0 || self.ptr.is_null() {
                return &[];
            }
            unsafe { slice::from_raw_parts(self.ptr, self.len) }
        }

        pub fn as_mut_slice(&mut self) -> &mut [u8] {
            if self.len == 0 || self.ptr.is_null() {
                return &mut [];
            }
            unsafe { slice::from_raw_parts_mut(self.ptr, self.len) }
        }

        #[allow(dead_code)]
        pub fn is_locked(&self) -> bool {
            self.locked
        }
    }

    impl Drop for LockedBytes {
        fn drop(&mut self) {
            if self.ptr.is_null() {
                return;
            }

            if self.len > 0 {
                self.as_mut_slice().zeroize();
            }

            let raw = self.ptr.cast::<c_void>();
            unsafe {
                if self.locked {
                    let _ = VirtualUnlock(raw, self.len);
                }
                let _ = VirtualFree(raw, 0, MEM_RELEASE);
            }

            self.ptr = std::ptr::null_mut();
            self.len = 0;
            self.locked = false;
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use zeroize::Zeroizing;

    use crate::error::VaultError;

    pub struct LockedBytes {
        data: Zeroizing<Vec<u8>>,
    }

    impl LockedBytes {
        pub fn zeroed(len: usize) -> Result<Self, VaultError> {
            Ok(Self {
                data: Zeroizing::new(vec![0u8; len]),
            })
        }

        pub fn from_slice(src: &[u8]) -> Result<Self, VaultError> {
            Ok(Self {
                data: Zeroizing::new(src.to_vec()),
            })
        }

        pub fn as_slice(&self) -> &[u8] {
            self.data.as_slice()
        }

        pub fn as_mut_slice(&mut self) -> &mut [u8] {
            self.data.as_mut_slice()
        }

        #[allow(dead_code)]
        pub fn is_locked(&self) -> bool {
            false
        }
    }
}

pub use platform::LockedBytes;