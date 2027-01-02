#[cfg(windows)]
mod platform {
    use std::slice;

    use zeroize::Zeroize;

    use crate::error::VaultError;
    use crate::platform_win;

    pub struct LockedBytes {
        ptr: *mut u8,
        len: usize,
        locked: bool,
    }

    impl LockedBytes {
        pub fn zeroed(len: usize) -> Result<Self, VaultError> {
            let (ptr, locked) = platform_win::alloc_locked(len)?;
            Ok(Self { ptr, len, locked })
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

            platform_win::free_locked(self.ptr, self.len, self.locked);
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