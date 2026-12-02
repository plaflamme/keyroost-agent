//! Cryptographic sealing primitive for cached PINs in RAM.
//!
//! Cached PINs are encrypted with AES-256-GCM using an ephemeral [`SealKey`].
//!
//! - On Linux, [`SealKey`] prefers the kernel crypto API (`AF_ALG` `gcm(aes)`),
//!   loading a random 256-bit key into the kernel socket and zeroizing the
//!   userspace copy immediately so the process can encrypt/decrypt via the fd
//!   without ever being able to read the key back.
//! - On non-Linux platforms (or if `AF_ALG` is unavailable in the kernel or
//!   sandbox), [`SealKey`] falls back to a 16 KiB random [`mem::Prekey`] in
//!   anonymous `mmap` memory (best-effort `mlock`, `MADV_DONTDUMP` on Linux)
//!   hashed with SHA-256 on each operation to derive a transient AES-256-GCM
//!   key in userspace.

#[cfg(target_os = "linux")]
mod af_alg;
mod mem;

use std::fmt;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use crate::pinentry::Applet;

/// Fixed plaintext block size for PINs up to 126 bytes (2-byte big-endian length prefix + payload + padding).
pub(super) const PADDED_BLOCK_LEN: usize = 128;

const NONCE_LEN: usize = 12;
#[cfg(any(target_os = "linux", test))]
const TAG_LEN: usize = 16;
const AAD_DOMAIN: &[u8; 24] = b"smith-agent-pin-cache-v1";
const AAD_LEN: usize = AAD_DOMAIN.len() + 1 + 16;

#[cfg(target_os = "linux")]
static AF_ALG_FALLBACK_WARNED: AtomicBool = AtomicBool::new(false);

enum SealKeyBackend {
    #[cfg(target_os = "linux")]
    AfAlg(af_alg::AfAlgKey),
    Userspace(mem::Prekey),
}

/// Ephemeral AES-256-GCM key used to seal cached PINs in RAM.
pub(super) struct SealKey(SealKeyBackend);

impl fmt::Debug for SealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let backend = match &self.0 {
            #[cfg(target_os = "linux")]
            SealKeyBackend::AfAlg(_) => "af_alg",
            SealKeyBackend::Userspace(_) => "prekey",
        };
        f.debug_struct("SealKey")
            .field("backend", &backend)
            .finish_non_exhaustive()
    }
}

impl SealKey {
    /// Generates a new ephemeral seal key, preferring Linux `AF_ALG` `gcm(aes)`
    /// and falling back to a 16 KiB userspace [`mem::Prekey`].
    pub(super) fn generate() -> Result<Self, getrandom::Error> {
        #[cfg(target_os = "linux")]
        match af_alg::AfAlgKey::generate() {
            Ok(key) => return Ok(Self(SealKeyBackend::AfAlg(key))),
            Err(af_alg::AfAlgInitError::Random(err)) => return Err(err),
            Err(af_alg::AfAlgInitError::Os(error)) => {
                if !AF_ALG_FALLBACK_WARNED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        %error,
                        "failed to initialize Linux AF_ALG gcm(aes) seal key; falling back to userspace prekey"
                    );
                }
            }
        }

        Ok(Self(SealKeyBackend::Userspace(mem::Prekey::generate()?)))
    }

    #[cfg(test)]
    fn generate_userspace() -> Result<Self, getrandom::Error> {
        Ok(Self(SealKeyBackend::Userspace(mem::Prekey::generate()?)))
    }

    #[cfg(all(test, target_os = "linux"))]
    fn is_af_alg(&self) -> bool {
        matches!(self.0, SealKeyBackend::AfAlg(_))
    }

    fn encrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        match &self.0 {
            #[cfg(target_os = "linux")]
            SealKeyBackend::AfAlg(key) => key.encrypt(nonce, aad, plaintext),
            SealKeyBackend::Userspace(prekey) => prekey.encrypt(nonce, aad, plaintext),
        }
    }

    fn decrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        match &self.0 {
            #[cfg(target_os = "linux")]
            SealKeyBackend::AfAlg(key) => key.decrypt(nonce, aad, ciphertext),
            SealKeyBackend::Userspace(prekey) => prekey.decrypt(nonce, aad, ciphertext),
        }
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
    nonce: Zeroizing<[u8; NONCE_LEN]>,
    ciphertext: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SealedPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedPin")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl SealedPin {
    /// Encrypts `pin` using `seal_key`, authenticated with `(applet, serial)` AAD
    /// and padded to a uniform block size for PINs up to 126 bytes.
    pub(super) fn seal(
        seal_key: &SealKey,
        applet: Applet,
        serial: u128,
        pin: &[u8],
    ) -> Result<Self, SealError> {
        let pin_len = u16::try_from(pin.len()).map_err(|_| SealError::PinTooLong(pin.len()))?;

        let mut nonce_bytes = Zeroizing::new([0u8; NONCE_LEN]);
        getrandom::getrandom(nonce_bytes.as_mut()).map_err(SealError::Random)?;

        let aad = build_aad(applet, serial);

        let mut padded = Zeroizing::new(vec![0u8; (2 + pin.len()).max(PADDED_BLOCK_LEN)]);
        padded[..2].copy_from_slice(&pin_len.to_be_bytes());
        padded[2..2 + pin.len()].copy_from_slice(pin);

        let ciphertext = seal_key
            .encrypt(&nonce_bytes, &aad, padded.as_slice())?
            .into();

        Ok(Self {
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    /// Decrypts and authenticates this sealed PIN with `seal_key` and `(applet, serial)`.
    /// Returns `None` on any authentication or framing error.
    pub(super) fn unseal(
        &self,
        seal_key: &SealKey,
        applet: Applet,
        serial: u128,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let aad = build_aad(applet, serial);
        let decrypted = seal_key.decrypt(&self.nonce, &aad, self.ciphertext.as_slice())?;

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

    fn test_backends() -> Vec<(&'static str, SealKey, SealKey)> {
        let mut backends = vec![(
            "userspace-prekey",
            SealKey::generate_userspace().expect("userspace key 1"),
            SealKey::generate_userspace().expect("userspace key 2"),
        )];

        let default_1 = SealKey::generate().expect("default key 1");
        let default_2 = SealKey::generate().expect("default key 2");
        #[cfg(target_os = "linux")]
        if default_1.is_af_alg() {
            backends.push(("linux-af_alg", default_1, default_2));
        } else {
            backends.push(("default-fallback", default_1, default_2));
        }
        #[cfg(not(target_os = "linux"))]
        backends.push(("default", default_1, default_2));

        backends
    }

    #[test]
    fn types_are_send_and_sync() {
        assert_send_sync::<SealKey>();
        assert_send_sync::<SealedPin>();
    }

    #[test]
    fn round_trip_various_pin_lengths_and_utf8() {
        let exact_126 = vec![b'x'; PADDED_BLOCK_LEN - 2];
        let long_200 = (0u8..200).collect::<Vec<_>>();

        let cases: &[(&[u8], Applet, u128)] = &[
            (b"", Applet::Piv, 0),
            (b"123456", Applet::Piv, 42),
            ("pässwörd-🔑".as_bytes(), Applet::OpenPgp, 0xDEAD_BEEF),
            (&exact_126, Applet::Piv, u128::MAX),
            (&long_200, Applet::OpenPgp, 99),
        ];

        for (name, key, _) in test_backends() {
            for &(pin, applet, serial) in cases {
                let sealed = SealedPin::seal(&key, applet, serial, pin)
                    .unwrap_or_else(|e| panic!("{name}: sealing valid PIN failed: {e}"));
                let unsealed = sealed.unseal(&key, applet, serial).unwrap_or_else(|| {
                    panic!("{name}: unsealing with matching key and AAD failed")
                });
                assert_eq!(unsealed.as_slice(), pin, "{name}: round-trip mismatch");
            }
        }
    }

    #[test]
    fn uniform_ciphertext_length_up_to_126_bytes() {
        let expected_len = PADDED_BLOCK_LEN + TAG_LEN; // 128-byte padded block + 16-byte GCM tag = 144

        for (name, key, _) in test_backends() {
            for len in [4usize, 8, 64, 126] {
                let pin = vec![b'7'; len];
                let sealed = SealedPin::seal(&key, Applet::Piv, 1, &pin)
                    .expect("sealing PIN should succeed");
                assert_eq!(
                    sealed.ciphertext().len(),
                    expected_len,
                    "{name}: PIN of length {len} must produce uniform {expected_len}-byte ciphertext"
                );
            }
        }
    }

    #[test]
    fn raw_ciphertext_does_not_contain_plaintext_pin() {
        let pin = b"9876543210";

        for (name, key, _) in test_backends() {
            let sealed =
                SealedPin::seal(&key, Applet::Piv, 7, pin).expect("sealing PIN should succeed");

            assert!(
                !sealed.ciphertext().windows(pin.len()).any(|w| w == pin),
                "{name}: raw ciphertext must not contain plaintext PIN bytes"
            );
        }
    }

    #[test]
    fn sealing_same_pin_twice_produces_distinct_nonces_and_ciphertexts() {
        let pin = b"123456";

        for (name, key, _) in test_backends() {
            let first =
                SealedPin::seal(&key, Applet::Piv, 1, pin).expect("first seal should succeed");
            let second =
                SealedPin::seal(&key, Applet::Piv, 1, pin).expect("second seal should succeed");

            assert_ne!(first.nonce, second.nonce, "{name}: nonces must differ");
            assert_ne!(
                first.ciphertext(),
                second.ciphertext(),
                "{name}: ciphertexts must differ"
            );
            assert_eq!(
                first
                    .unseal(&key, Applet::Piv, 1)
                    .as_deref()
                    .map(Vec::as_slice),
                Some(pin.as_slice()),
                "{name}: first unseal mismatch"
            );
            assert_eq!(
                second
                    .unseal(&key, Applet::Piv, 1)
                    .as_deref()
                    .map(Vec::as_slice),
                Some(pin.as_slice()),
                "{name}: second unseal mismatch"
            );
        }
    }

    #[test]
    fn authentication_and_aad_failures_return_none() {
        let pin = b"654321";

        for (name, key, wrong_key) in test_backends() {
            let sealed = SealedPin::seal(&key, Applet::Piv, 0x1234, pin)
                .expect("sealing PIN should succeed");

            // Wrong SealKey
            assert!(
                sealed.unseal(&wrong_key, Applet::Piv, 0x1234).is_none(),
                "{name}: wrong key must fail"
            );

            // Wrong Applet (Piv vs OpenPgp)
            assert!(
                sealed.unseal(&key, Applet::OpenPgp, 0x1234).is_none(),
                "{name}: wrong applet AAD must fail"
            );

            // Wrong serial
            assert!(
                sealed.unseal(&key, Applet::Piv, 0x1235).is_none(),
                "{name}: wrong serial AAD must fail"
            );

            // Flipped bit in ciphertext
            let mut tampered_ct = SealedPin::seal(&key, Applet::Piv, 0x1234, pin)
                .expect("sealing PIN should succeed");
            tampered_ct.ciphertext_mut()[0] ^= 0x01;
            assert!(
                tampered_ct.unseal(&key, Applet::Piv, 0x1234).is_none(),
                "{name}: tampered ciphertext must fail"
            );

            // Flipped bit in nonce
            let mut tampered_nonce = SealedPin::seal(&key, Applet::Piv, 0x1234, pin)
                .expect("sealing PIN should succeed");
            tampered_nonce.nonce[0] ^= 0x80;
            assert!(
                tampered_nonce.unseal(&key, Applet::Piv, 0x1234).is_none(),
                "{name}: tampered nonce must fail"
            );
        }
    }

    #[test]
    fn rejects_pin_longer_than_u16_max() {
        let key = SealKey::generate().expect("seal key generation should succeed");
        let oversized = vec![b'a'; usize::from(u16::MAX) + 1];

        let err = SealedPin::seal(&key, Applet::Piv, 1, &oversized)
            .expect_err("oversized PIN should be rejected");
        assert!(matches!(err, SealError::PinTooLong(len) if len == oversized.len()));
    }
}
