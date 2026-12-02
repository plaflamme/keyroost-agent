#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
#[cfg(target_os = "linux")]
use memmap2::Advice;
#[cfg(unix)]
use memmap2::MmapMut;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::{NONCE_LEN, SealError};

/// Size of the software prekey buffer (16 KiB, a multiple of 4 KiB and 16 KiB pages).
const PREKEY_LEN: usize = 16 * 1024;

#[cfg(unix)]
static MLOCK_WARNED: AtomicBool = AtomicBool::new(false);

/// 16 KiB random userspace prekey used to transiently derive an AES-256-GCM key.
pub(super) enum Prekey {
    #[cfg(unix)]
    Mmap {
        mmap: MmapMut,
        locked: bool,
    },
    Heap(Box<[u8; PREKEY_LEN]>),
}

impl Prekey {
    #[cfg(unix)]
    fn allocate() -> Self {
        let mmap = match MmapMut::map_anon(PREKEY_LEN) {
            Ok(mmap) => mmap,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "failed to mmap PIN cache prekey; falling back to heap allocation"
                );
                return Self::Heap(Box::new([0u8; PREKEY_LEN]));
            }
        };

        let locked = match mmap.lock() {
            Ok(()) => true,
            Err(error) => {
                if !MLOCK_WARNED.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        %error,
                        "failed to mlock PIN cache prekey; continuing without memory lock"
                    );
                }
                false
            }
        };

        #[cfg(target_os = "linux")]
        if let Err(error) = mmap.advise(Advice::DontDump) {
            tracing::warn!(
                %error,
                "failed to mark PIN cache prekey MADV_DONTDUMP; continuing"
            );
        }

        Self::Mmap { mmap, locked }
    }

    #[cfg(not(unix))]
    fn allocate() -> Self {
        Self::Heap(Box::new([0u8; PREKEY_LEN]))
    }

    pub(super) fn generate() -> Result<Self, getrandom::Error> {
        let mut prekey = Self::allocate();
        getrandom::getrandom(prekey.as_mut_slice())?;
        Ok(prekey)
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            #[cfg(unix)]
            Self::Mmap { mmap, .. } => mmap.as_ref(),
            Self::Heap(buf) => buf.as_slice(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            #[cfg(unix)]
            Self::Mmap { mmap, .. } => mmap.as_mut(),
            Self::Heap(buf) => buf.as_mut_slice(),
        }
    }

    fn derive_key(&self) -> Zeroizing<[u8; 32]> {
        let mut key = Zeroizing::new([0u8; 32]);
        Sha256::new_with_prefix(self.as_slice()).finalize_into(
            sha2::digest::generic_array::GenericArray::from_mut_slice(key.as_mut()),
        );
        key
    }

    pub(super) fn encrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        let key = self.derive_key();
        let cipher = Aes256Gcm::new_from_slice(key.as_slice()).map_err(|_| SealError::Cipher)?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| SealError::Cipher)?;
        drop(cipher);
        drop(key);
        Ok(ciphertext)
    }

    pub(super) fn decrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        let key = self.derive_key();
        let cipher = Aes256Gcm::new_from_slice(key.as_slice()).ok()?;
        let decrypted = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok()
            .map(Zeroizing::new);
        drop(cipher);
        drop(key);
        decrypted
    }
}

impl Drop for Prekey {
    fn drop(&mut self) {
        self.as_mut_slice().zeroize();

        #[cfg(unix)]
        if let Self::Mmap { mmap, locked } = self
            && *locked
        {
            let _ = mmap.unlock();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prekey_generate_produces_nonzero_distinct_random_buffers() {
        let first = Prekey::generate().expect("first prekey generation should succeed");
        let second = Prekey::generate().expect("second prekey generation should succeed");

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
}
