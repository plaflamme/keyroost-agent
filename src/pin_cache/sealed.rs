//! Cryptographic sealing primitive for cached PINs in RAM.
//!
//! Cached PINs are encrypted with AES-256-GCM using a transient 256-bit key
//! derived via SHA-256 over a 16 KiB random prekey ([`LockedPrekey`]). On Unix,
//! the prekey is allocated with anonymous `mmap`, best-effort locked into RAM
//! with `mlock`, and excluded from core dumps on Linux via `MADV_DONTDUMP`.

use std::fmt;
#[cfg(unix)]
use std::{
    ptr::{self, NonNull},
    slice,
    sync::atomic::{AtomicBool, Ordering},
};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::pinentry::Applet;

/// Size of the shielded prekey buffer (16 KiB, a multiple of 4 KiB and 16 KiB pages).
pub(super) const PREKEY_LEN: usize = 16 * 1024;

/// Fixed plaintext block size for PINs up to 126 bytes (2-byte big-endian length prefix + payload + padding).
pub(super) const PADDED_BLOCK_LEN: usize = 128;

const NONCE_LEN: usize = 12;
const AAD_DOMAIN: &[u8; 24] = b"smith-agent-pin-cache-v1";
const AAD_LEN: usize = AAD_DOMAIN.len() + 1 + 16;

#[cfg(unix)]
static MLOCK_WARNED: AtomicBool = AtomicBool::new(false);

enum PrekeyBacking {
    #[cfg(unix)]
    Mmap {
        ptr: NonNull<u8>,
        locked: bool,
    },
    Heap(Box<[u8; PREKEY_LEN]>),
}

// SAFETY: `PrekeyBacking` exclusively owns its backing buffer (either an anonymous
// `mmap` allocation or a heap `Box`), never aliases the pointer, and never mutates
// the buffer after construction except in `Drop` (which has `&mut self`).
unsafe impl Send for PrekeyBacking {}

// SAFETY: Shared references (`&PrekeyBacking`) only read immutable bytes after
// construction and perform no interior mutability.
unsafe impl Sync for PrekeyBacking {}

impl PrekeyBacking {
    #[cfg(unix)]
    fn allocate() -> Self {
        // SAFETY: Anonymous private mapping with `fd = -1` and `offset = 0` requests
        // `PREKEY_LEN` zero-initialized read/write bytes from the OS.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                PREKEY_LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };

        if raw == libc::MAP_FAILED || raw.is_null() {
            tracing::warn!(
                error = %std::io::Error::last_os_error(),
                "failed to mmap PIN cache prekey; falling back to heap allocation"
            );
            return Self::Heap(Box::new([0u8; PREKEY_LEN]));
        }

        let Some(ptr) = NonNull::new(raw.cast::<u8>()) else {
            return Self::Heap(Box::new([0u8; PREKEY_LEN]));
        };

        // SAFETY: `raw` is a valid, page-aligned `mmap` allocation of `PREKEY_LEN` bytes.
        let locked = unsafe { libc::mlock(raw, PREKEY_LEN) == 0 };
        if !locked && !MLOCK_WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                error = %std::io::Error::last_os_error(),
                "failed to mlock PIN cache prekey; continuing without memory lock"
            );
        }

        #[cfg(target_os = "linux")]
        {
            // SAFETY: `raw` is a valid, page-aligned `mmap` allocation of `PREKEY_LEN` bytes.
            if unsafe { libc::madvise(raw, PREKEY_LEN, libc::MADV_DONTDUMP) } != 0 {
                tracing::warn!(
                    error = %std::io::Error::last_os_error(),
                    "failed to mark PIN cache prekey MADV_DONTDUMP; continuing"
                );
            }
        }

        Self::Mmap { ptr, locked }
    }

    #[cfg(not(unix))]
    fn allocate() -> Self {
        Self::Heap(Box::new([0u8; PREKEY_LEN]))
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            #[cfg(unix)]
            Self::Mmap { ptr, .. } => {
                // SAFETY: `ptr` points to an initialized, owned `mmap` allocation of
                // `PREKEY_LEN` bytes valid for the lifetime of `self`.
                unsafe { slice::from_raw_parts(ptr.as_ptr(), PREKEY_LEN) }
            }
            Self::Heap(buf) => buf.as_slice(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            #[cfg(unix)]
            Self::Mmap { ptr, .. } => {
                // SAFETY: `ptr` points to an exclusively owned, initialized `mmap`
                // allocation of `PREKEY_LEN` bytes valid for the lifetime of `self`.
                unsafe { slice::from_raw_parts_mut(ptr.as_ptr(), PREKEY_LEN) }
            }
            Self::Heap(buf) => buf.as_mut_slice(),
        }
    }
}

impl Drop for PrekeyBacking {
    fn drop(&mut self) {
        self.as_mut_slice().zeroize();

        #[cfg(unix)]
        if let Self::Mmap { ptr, locked } = *self {
            let raw = ptr.as_ptr().cast::<libc::c_void>();
            if locked {
                // SAFETY: `raw` was locked with `mlock(raw, PREKEY_LEN)` during allocation
                // and has not been unlocked yet.
                let _ = unsafe { libc::munlock(raw, PREKEY_LEN) };
            }
            // SAFETY: `raw` was returned by `mmap` with length `PREKEY_LEN` and is owned
            // exclusively by `self`.
            let _ = unsafe { libc::munmap(raw, PREKEY_LEN) };
        }
    }
}

/// 16 KiB random prekey used to transiently derive the AES-256-GCM key.
pub(super) struct LockedPrekey {
    backing: PrekeyBacking,
}

impl fmt::Debug for LockedPrekey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedPrekey")
            .field("len", &PREKEY_LEN)
            .finish_non_exhaustive()
    }
}

impl LockedPrekey {
    /// Allocates a new 16 KiB prekey buffer and fills it with OS CSPRNG bytes.
    pub(super) fn generate() -> Result<Self, getrandom::Error> {
        let mut backing = PrekeyBacking::allocate();
        getrandom::getrandom(backing.as_mut_slice())?;
        Ok(Self { backing })
    }

    /// Derives a transient 256-bit key by hashing the entire prekey with SHA-256.
    pub(super) fn derive_key(&self) -> Zeroizing<[u8; 32]> {
        let mut key = Zeroizing::new([0u8; 32]);
        let mut digest = Sha256::digest(self.backing.as_slice());
        key.copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
        key
    }

    #[cfg(test)]
    fn as_slice(&self) -> &[u8] {
        self.backing.as_slice()
    }
}

/// Errors returned when sealing a PIN.
#[derive(Debug)]
pub(super) enum SealError {
    /// PIN exceeds the maximum supported length (`u16::MAX` bytes).
    PinTooLong(usize),
    /// OS random number generator failed.
    Random(getrandom::Error),
    /// AEAD cipher operation failed.
    Cipher,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PinTooLong(len) => {
                write!(f, "PIN length ({len} bytes) exceeds maximum ({})", u16::MAX)
            }
            Self::Random(err) => write!(f, "failed to generate random bytes: {err}"),
            Self::Cipher => f.write_str("AES-256-GCM encryption failed"),
        }
    }
}

impl std::error::Error for SealError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Random(err) => Some(err),
            Self::PinTooLong(_) | Self::Cipher => None,
        }
    }
}

fn build_aad(applet: Applet, serial: u128) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[..AAD_DOMAIN.len()].copy_from_slice(AAD_DOMAIN);
    aad[AAD_DOMAIN.len()] = match applet {
        Applet::Piv => 1,
        Applet::OpenPgp => 2,
    };
    aad[AAD_DOMAIN.len() + 1..].copy_from_slice(&serial.to_be_bytes());
    aad
}

/// A PIN encrypted at rest in RAM using AES-256-GCM bound to `(applet, serial)`.
pub(super) struct SealedPin {
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedPin")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl Drop for SealedPin {
    fn drop(&mut self) {
        self.nonce.zeroize();
        self.ciphertext.zeroize();
    }
}

impl SealedPin {
    /// Encrypts `pin` using a transient key derived from `prekey`, authenticated with
    /// `(applet, serial)` AAD and padded to a uniform block size for PINs up to 126 bytes.
    pub(super) fn seal(
        prekey: &LockedPrekey,
        applet: Applet,
        serial: u128,
        pin: &[u8],
    ) -> Result<Self, SealError> {
        let pin_len = u16::try_from(pin.len()).map_err(|_| SealError::PinTooLong(pin.len()))?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce_bytes).map_err(SealError::Random)?;

        let key = prekey.derive_key();
        let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| SealError::Cipher)?;
        let aad = build_aad(applet, serial);
        let nonce = Nonce::from(nonce_bytes);

        let ciphertext = if pin.len() <= PADDED_BLOCK_LEN - 2 {
            let mut padded = Zeroizing::new([0u8; PADDED_BLOCK_LEN]);
            padded[..2].copy_from_slice(&pin_len.to_be_bytes());
            padded[2..2 + pin.len()].copy_from_slice(pin);
            cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: padded.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| SealError::Cipher)?
        } else {
            let mut padded = Zeroizing::new(vec![0u8; 2 + pin.len()]);
            padded[..2].copy_from_slice(&pin_len.to_be_bytes());
            padded[2..].copy_from_slice(pin);
            cipher
                .encrypt(
                    &nonce,
                    Payload {
                        msg: padded.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|_| SealError::Cipher)?
        };

        drop(cipher);
        drop(key);

        Ok(Self {
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    /// Decrypts and authenticates this sealed PIN with `prekey` and `(applet, serial)`.
    /// Returns `None` on any authentication or framing error.
    pub(super) fn unseal(
        &self,
        prekey: &LockedPrekey,
        applet: Applet,
        serial: u128,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let key = prekey.derive_key();
        let cipher = Aes256Gcm::new_from_slice(&*key).ok()?;
        let aad = build_aad(applet, serial);
        let nonce = Nonce::from(self.nonce);

        let decrypted = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: self.ciphertext.as_slice(),
                        aad: &aad,
                    },
                )
                .ok()?,
        );
        drop(cipher);
        drop(key);

        if decrypted.len() < 2 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([decrypted[0], decrypted[1]]));
        let end = 2usize.checked_add(len)?;
        if end > decrypted.len() {
            return None;
        }

        Some(Zeroizing::new(decrypted[2..end].to_vec()))
    }

    #[cfg(test)]
    pub(super) fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    #[cfg(test)]
    pub(super) fn ciphertext_mut(&mut self) -> &mut [u8] {
        &mut self.ciphertext
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn types_are_send_and_sync() {
        assert_send_sync::<LockedPrekey>();
        assert_send_sync::<SealedPin>();
    }

    #[test]
    fn prekey_generate_produces_nonzero_distinct_random_buffers() {
        let first = LockedPrekey::generate().expect("first prekey generation should succeed");
        let second = LockedPrekey::generate().expect("second prekey generation should succeed");

        assert_eq!(first.as_slice().len(), PREKEY_LEN);
        assert_eq!(second.as_slice().len(), PREKEY_LEN);
        assert!(
            first.as_slice().iter().any(|&b| b != 0),
            "first prekey should not be all zeros"
        );
        assert!(
            second.as_slice().iter().any(|&b| b != 0),
            "second prekey should not be all zeros"
        );
        assert_ne!(
            first.as_slice(),
            second.as_slice(),
            "two generated prekeys must differ"
        );
        assert_ne!(&*first.derive_key(), &*second.derive_key());
    }

    #[test]
    fn round_trip_various_pin_lengths_and_utf8() {
        let prekey = LockedPrekey::generate().expect("prekey generation should succeed");
        let exact_126 = vec![b'x'; PADDED_BLOCK_LEN - 2];
        let long_200 = (0u8..200).collect::<Vec<_>>();

        let cases: &[(&[u8], Applet, u128)] = &[
            (b"", Applet::Piv, 0),
            (b"123456", Applet::Piv, 42),
            ("pässwörd-🔑".as_bytes(), Applet::OpenPgp, 0xDEAD_BEEF),
            (&exact_126, Applet::Piv, u128::MAX),
            (&long_200, Applet::OpenPgp, 99),
        ];

        for &(pin, applet, serial) in cases {
            let sealed = SealedPin::seal(&prekey, applet, serial, pin)
                .expect("sealing valid PIN should succeed");
            let unsealed = sealed
                .unseal(&prekey, applet, serial)
                .expect("unsealing with matching prekey and AAD should succeed");
            assert_eq!(unsealed.as_slice(), pin);
        }
    }

    #[test]
    fn uniform_ciphertext_length_up_to_126_bytes() {
        let prekey = LockedPrekey::generate().expect("prekey generation should succeed");
        let expected_len = PADDED_BLOCK_LEN + 16; // 128-byte padded block + 16-byte GCM tag = 144

        for len in [4usize, 8, 64, 126] {
            let pin = vec![b'7'; len];
            let sealed =
                SealedPin::seal(&prekey, Applet::Piv, 1, &pin).expect("sealing PIN should succeed");
            assert_eq!(
                sealed.ciphertext().len(),
                expected_len,
                "PIN of length {len} must produce uniform {expected_len}-byte ciphertext"
            );
        }
    }

    #[test]
    fn raw_ciphertext_does_not_contain_plaintext_pin() {
        let prekey = LockedPrekey::generate().expect("prekey generation should succeed");
        let pin = b"9876543210";
        let sealed =
            SealedPin::seal(&prekey, Applet::Piv, 7, pin).expect("sealing PIN should succeed");

        assert!(
            !sealed.ciphertext().windows(pin.len()).any(|w| w == pin),
            "raw ciphertext must not contain plaintext PIN bytes"
        );
    }

    #[test]
    fn sealing_same_pin_twice_produces_distinct_nonces_and_ciphertexts() {
        let prekey = LockedPrekey::generate().expect("prekey generation should succeed");
        let pin = b"123456";

        let first =
            SealedPin::seal(&prekey, Applet::Piv, 1, pin).expect("first seal should succeed");
        let second =
            SealedPin::seal(&prekey, Applet::Piv, 1, pin).expect("second seal should succeed");

        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext(), second.ciphertext());
        assert_eq!(
            first
                .unseal(&prekey, Applet::Piv, 1)
                .as_deref()
                .map(Vec::as_slice),
            Some(pin.as_slice())
        );
        assert_eq!(
            second
                .unseal(&prekey, Applet::Piv, 1)
                .as_deref()
                .map(Vec::as_slice),
            Some(pin.as_slice())
        );
    }

    #[test]
    fn authentication_and_aad_failures_return_none() {
        let prekey = LockedPrekey::generate().expect("prekey generation should succeed");
        let wrong_prekey =
            LockedPrekey::generate().expect("wrong prekey generation should succeed");
        let pin = b"654321";

        let sealed =
            SealedPin::seal(&prekey, Applet::Piv, 0x1234, pin).expect("sealing PIN should succeed");

        // Wrong LockedPrekey
        assert!(sealed.unseal(&wrong_prekey, Applet::Piv, 0x1234).is_none());

        // Wrong Applet (Piv vs OpenPgp)
        assert!(sealed.unseal(&prekey, Applet::OpenPgp, 0x1234).is_none());

        // Wrong serial
        assert!(sealed.unseal(&prekey, Applet::Piv, 0x1235).is_none());

        // Flipped bit in ciphertext
        let mut tampered_ct =
            SealedPin::seal(&prekey, Applet::Piv, 0x1234, pin).expect("sealing PIN should succeed");
        tampered_ct.ciphertext_mut()[0] ^= 0x01;
        assert!(tampered_ct.unseal(&prekey, Applet::Piv, 0x1234).is_none());

        // Flipped bit in nonce
        let mut tampered_nonce =
            SealedPin::seal(&prekey, Applet::Piv, 0x1234, pin).expect("sealing PIN should succeed");
        tampered_nonce.nonce[0] ^= 0x80;
        assert!(
            tampered_nonce
                .unseal(&prekey, Applet::Piv, 0x1234)
                .is_none()
        );
    }

    #[test]
    fn rejects_pin_longer_than_u16_max() {
        let prekey = LockedPrekey::generate().expect("prekey generation should succeed");
        let oversized = vec![b'a'; usize::from(u16::MAX) + 1];

        let err = SealedPin::seal(&prekey, Applet::Piv, 1, &oversized)
            .expect_err("oversized PIN should be rejected");
        assert!(matches!(err, SealError::PinTooLong(len) if len == oversized.len()));
    }
}
