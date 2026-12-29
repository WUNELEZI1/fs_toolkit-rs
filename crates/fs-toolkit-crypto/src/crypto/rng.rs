//! Operating-system CSPRNG adapter (fail-closed).
//!
//! Only OS randomness is used: `BCryptGenRandom` with the system-preferred RNG on Windows,
//! and `getrandom(2)` with a `/dev/urandom` fallback on Unix. There is no time, PID, counter
//! or deterministic fallback; if the OS source cannot deliver the full request an error is
//! returned and no partial/weak key material is exposed as success.

use fs_toolkit_base::error::{Error, ErrorKind, Result};

/// Fill `dest` with cryptographically secure random bytes from the OS CSPRNG.
///
/// An empty buffer succeeds without calling into the OS. Any OS failure, short
/// `/dev/urandom` read or unsupported platform returns an error (fail-closed).
pub fn fill(dest: &mut [u8]) -> Result<()> {
    if dest.is_empty() {
        return Ok(());
    }
    imp::fill(dest)
}

/// Allocate and return `len` cryptographically secure random bytes from the OS CSPRNG.
///
/// Allocation failure is reported as an error instead of panicking; the buffer is
/// zero-initialized before filling so no uninitialized memory can be returned.
pub fn bytes(len: usize) -> Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    out.try_reserve_exact(len).map_err(|_| {
        Error::kind(
            format!("OS CSPRNG buffer allocation of {len} bytes failed"),
            ErrorKind::Length,
        )
    })?;
    out.resize(len, 0);
    fill(&mut out)?;
    Ok(out)
}

#[cfg(unix)]
mod imp {
    use super::*;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use std::ffi::c_void;
    use std::io::Read;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe extern "C" {
        fn getrandom(buf: *mut c_void, buflen: usize, flags: u32) -> isize;
    }

    fn os_error(context: &str, err: &std::io::Error) -> Error {
        let code = err.raw_os_error().map(|c| c as u32).unwrap_or(0);
        Error::os(format!("{context}: {err}"), code)
    }

    fn urandom(dest: &mut [u8]) -> Result<()> {
        let mut file = std::fs::File::open("/dev/urandom")
            .map_err(|e| os_error("open /dev/urandom failed", &e))?;
        let mut filled = 0usize;
        while filled < dest.len() {
            match file.read(&mut dest[filled..]) {
                Ok(0) => {
                    return Err(Error::kind(
                        "unexpected EOF from /dev/urandom",
                        ErrorKind::Io,
                    ));
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(os_error("read /dev/urandom failed", &e)),
            }
        }
        Ok(())
    }

    pub(super) fn fill(dest: &mut [u8]) -> Result<()> {
        if dest.is_empty() {
            return Ok(());
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut filled = 0usize;
            let mut need_fallback = false;
            while filled < dest.len() {
                let remaining = &mut dest[filled..];
                // SAFETY: `remaining` is a valid writable slice for `remaining.len()` bytes.
                let n =
                    unsafe { getrandom(remaining.as_mut_ptr() as *mut c_void, remaining.len(), 0) };
                if n > 0 {
                    filled += n as usize;
                    continue;
                }
                if n == 0 {
                    need_fallback = true;
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(4) {
                    // EINTR: retry the same range.
                    continue;
                }
                need_fallback = true;
                break;
            }
            if !need_fallback {
                return Ok(());
            }
            urandom(&mut dest[filled..])
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            urandom(dest)
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ffi::c_void;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    pub(super) fn fill(dest: &mut [u8]) -> Result<()> {
        let mut filled = 0usize;
        while filled < dest.len() {
            let chunk_len = (dest.len() - filled).min(u32::MAX as usize);
            let chunk = &mut dest[filled..filled + chunk_len];
            // SAFETY: `chunk` is a valid writable buffer of `chunk_len` bytes, and the
            // system-preferred RNG pseudo-handle is accepted with a null algorithm handle.
            let status = unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk_len as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status < 0 {
                return Err(Error::os(
                    format!(
                        "BCryptGenRandom failed with NTSTATUS 0x{:08X}",
                        status as u32
                    ),
                    status as u32,
                ));
            }
            filled += chunk_len;
        }
        Ok(())
    }
}

#[cfg(not(any(unix, windows)))]
mod imp {
    use super::*;

    pub(super) fn fill(_dest: &mut [u8]) -> Result<()> {
        Err(Error::kind(
            "no OS CSPRNG available on this platform",
            ErrorKind::Unsupported,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_length_is_ok() {
        let mut empty = [];
        fill(&mut empty).unwrap();
        assert_eq!(bytes(0).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn large_buffers_are_filled_and_differ() {
        let a = bytes(1024 * 1024).unwrap();
        let b = bytes(1024 * 1024).unwrap();
        assert_eq!(a.len(), 1024 * 1024);
        assert!(a.iter().any(|&x| x != 0));
        assert_ne!(a, b);

        let mut c = vec![0u8; 4096];
        fill(&mut c).unwrap();
        assert!(c.iter().any(|&x| x != 0));
        let mut d = vec![0u8; 4096];
        fill(&mut d).unwrap();
        assert_ne!(c, d);
    }

    #[test]
    fn repeated_small_fills_are_distinct() {
        let mut seen = Vec::new();
        for _ in 0..8 {
            let mut block = [0u8; 32];
            fill(&mut block).unwrap();
            assert_ne!(block, [0u8; 32]);
            assert!(!seen.contains(&block));
            seen.push(block);
        }
    }

    #[test]
    fn impossible_allocation_returns_error_not_panic() {
        assert!(bytes(usize::MAX).is_err());
    }
}
