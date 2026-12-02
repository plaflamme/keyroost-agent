use std::{
    io,
    mem::{size_of, zeroed},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr,
};

use zeroize::Zeroizing;

use super::{NONCE_LEN, SealError, TAG_LEN};

const KEY_LEN: usize = 32;
const ALG_TYPE_AEAD: &[u8] = b"aead";
const ALG_NAME_GCM_AES: &[u8] = b"gcm(aes)";

pub(super) enum AfAlgInitError {
    Random(getrandom::Error),
    Os(io::Error),
}

#[repr(C)]
struct AfAlgIv {
    ivlen: u32,
    iv: [u8; NONCE_LEN],
}

#[repr(C)]
struct AlignedCmsgBuf<const N: usize> {
    _align: [libc::cmsghdr; 0],
    buf: [u8; N],
}

// Space for three control messages: ALG_SET_OP (u32), ALG_SET_IV (AfAlgIv),
// and ALG_SET_AEAD_ASSOCLEN (u32). 128 bytes comfortably covers both 32-bit
// and 64-bit Linux CMSG_SPACE alignment padding.
const CMSG_BUF_LEN: usize = 128;

/// Kernel-held AES-256-GCM key accessed through a Linux `AF_ALG` socket.
///
/// Once configured via `ALG_SET_KEY`, the raw key is zeroized in userspace
/// and cannot be read back from the kernel. Dropping `AfAlgKey` closes the
/// transform fd, causing the kernel to free and wipe the key schedule.
pub(super) struct AfAlgKey {
    fd: OwnedFd,
}

fn retry_eintr<T>(mut f: impl FnMut() -> T, is_err: impl Fn(&T) -> bool) -> io::Result<T> {
    loop {
        let res = f();
        if !is_err(&res) {
            return Ok(res);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

impl AfAlgKey {
    pub(super) fn generate() -> Result<Self, AfAlgInitError> {
        // SAFETY: Standard Linux AF_ALG socket creation with CLOEXEC.
        let raw_fd =
            unsafe { libc::socket(libc::AF_ALG, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
        if raw_fd < 0 {
            return Err(AfAlgInitError::Os(io::Error::last_os_error()));
        }
        // SAFETY: `raw_fd` is a newly created valid file descriptor owned by us.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // SAFETY: `sockaddr_alg` is a plain C struct safe to zero-initialize.
        let mut addr: libc::sockaddr_alg = unsafe { zeroed() };
        addr.salg_family = u16::try_from(libc::AF_ALG)
            .map_err(|_| AfAlgInitError::Os(io::Error::from_raw_os_error(libc::EINVAL)))?;
        addr.salg_type[..ALG_TYPE_AEAD.len()].copy_from_slice(ALG_TYPE_AEAD);
        addr.salg_name[..ALG_NAME_GCM_AES.len()].copy_from_slice(ALG_NAME_GCM_AES);

        let addr_len = libc::socklen_t::try_from(size_of::<libc::sockaddr_alg>())
            .map_err(|_| AfAlgInitError::Os(io::Error::from_raw_os_error(libc::EINVAL)))?;
        // SAFETY: `fd` is valid and `addr` is properly initialized for `addr_len` bytes.
        if unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                addr_len,
            )
        } < 0
        {
            return Err(AfAlgInitError::Os(io::Error::last_os_error()));
        }

        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::getrandom(key.as_mut()).map_err(AfAlgInitError::Random)?;

        let key_len = libc::socklen_t::try_from(key.len())
            .map_err(|_| AfAlgInitError::Os(io::Error::from_raw_os_error(libc::EINVAL)))?;
        // SAFETY: `fd` is a bound AF_ALG transform socket and `key` is valid for `key_len` bytes.
        let set_key_rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_ALG,
                libc::ALG_SET_KEY,
                key.as_ptr().cast::<libc::c_void>(),
                key_len,
            )
        };
        drop(key);
        if set_key_rc < 0 {
            return Err(AfAlgInitError::Os(io::Error::last_os_error()));
        }

        let tag_len = libc::socklen_t::try_from(TAG_LEN)
            .map_err(|_| AfAlgInitError::Os(io::Error::from_raw_os_error(libc::EINVAL)))?;
        // SAFETY: For `ALG_SET_AEAD_AUTHSIZE`, Linux expects a null `optval` and `optlen = tag_len`.
        if unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_ALG,
                libc::ALG_SET_AEAD_AUTHSIZE,
                ptr::null(),
                tag_len,
            )
        } < 0
        {
            return Err(AfAlgInitError::Os(io::Error::last_os_error()));
        }

        Ok(Self { fd })
    }

    fn send_aead_op(
        &self,
        op: u32,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        input: &[u8],
    ) -> io::Result<OwnedFd> {
        let op_raw = retry_eintr(
            // SAFETY: `self.fd` is a bound AF_ALG transform fd; null peer pointers are valid.
            || unsafe {
                libc::accept4(
                    self.fd.as_raw_fd(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            },
            |&rc| rc < 0,
        )?;
        // SAFETY: `op_raw` is a newly accepted valid file descriptor owned by us.
        let op_fd = unsafe { OwnedFd::from_raw_fd(op_raw) };

        let assoclen = u32::try_from(aad.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "AAD too large"))?;
        let iv = AfAlgIv {
            #[allow(clippy::cast_possible_truncation)]
            ivlen: NONCE_LEN as u32,
            iv: *nonce,
        };

        let mut iov = [
            libc::iovec {
                iov_base: aad.as_ptr().cast_mut().cast::<libc::c_void>(),
                iov_len: aad.len(),
            },
            libc::iovec {
                iov_base: input.as_ptr().cast_mut().cast::<libc::c_void>(),
                iov_len: input.len(),
            },
        ];

        let mut cmsg_storage = AlignedCmsgBuf {
            _align: [],
            buf: [0u8; CMSG_BUF_LEN],
        };

        // SAFETY: `CMSG_SPACE` is a pure size calculation on constant payload sizes.
        let total_cmsg_len = unsafe {
            libc::CMSG_SPACE(u32::try_from(size_of::<u32>()).unwrap_or(0)) as usize
                + libc::CMSG_SPACE(u32::try_from(size_of::<AfAlgIv>()).unwrap_or(0)) as usize
                + libc::CMSG_SPACE(u32::try_from(size_of::<u32>()).unwrap_or(0)) as usize
        };
        debug_assert!(total_cmsg_len <= CMSG_BUF_LEN);

        // SAFETY: `msghdr` is a plain C struct safe to zero-initialize.
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_iov = iov.as_mut_ptr();
        msg.msg_iovlen = iov.len() as _;
        msg.msg_control = cmsg_storage.buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = total_cmsg_len as _;

        // SAFETY: `msg_control` is properly aligned and sized for all three control messages.
        unsafe {
            let cmsg1 = libc::CMSG_FIRSTHDR(&raw const msg);
            assert!(!cmsg1.is_null());
            (*cmsg1).cmsg_level = libc::SOL_ALG;
            (*cmsg1).cmsg_type = libc::ALG_SET_OP;
            (*cmsg1).cmsg_len = libc::CMSG_LEN(u32::try_from(size_of::<u32>()).unwrap_or(0)) as _;
            ptr::copy_nonoverlapping(
                (&raw const op).cast::<u8>(),
                libc::CMSG_DATA(cmsg1),
                size_of::<u32>(),
            );

            let cmsg2 = libc::CMSG_NXTHDR(&raw const msg, cmsg1);
            assert!(!cmsg2.is_null());
            (*cmsg2).cmsg_level = libc::SOL_ALG;
            (*cmsg2).cmsg_type = libc::ALG_SET_IV;
            (*cmsg2).cmsg_len =
                libc::CMSG_LEN(u32::try_from(size_of::<AfAlgIv>()).unwrap_or(0)) as _;
            ptr::copy_nonoverlapping(
                (&raw const iv).cast::<u8>(),
                libc::CMSG_DATA(cmsg2),
                size_of::<AfAlgIv>(),
            );

            let cmsg3 = libc::CMSG_NXTHDR(&raw const msg, cmsg2);
            assert!(!cmsg3.is_null());
            (*cmsg3).cmsg_level = libc::SOL_ALG;
            (*cmsg3).cmsg_type = libc::ALG_SET_AEAD_ASSOCLEN;
            (*cmsg3).cmsg_len = libc::CMSG_LEN(u32::try_from(size_of::<u32>()).unwrap_or(0)) as _;
            ptr::copy_nonoverlapping(
                (&raw const assoclen).cast::<u8>(),
                libc::CMSG_DATA(cmsg3),
                size_of::<u32>(),
            );
        }

        let expected_sent = aad.len() + input.len();
        let sent = retry_eintr(
            // SAFETY: `op_fd` is valid and `msg` points to valid live buffers.
            || unsafe { libc::sendmsg(op_fd.as_raw_fd(), &raw const msg, 0) },
            |&rc| rc < 0,
        )?;
        if usize::try_from(sent).ok() != Some(expected_sent) {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short AF_ALG sendmsg",
            ));
        }

        Ok(op_fd)
    }

    pub(super) fn encrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, SealError> {
        #[allow(clippy::cast_sign_loss)]
        let op_fd = self
            .send_aead_op(libc::ALG_OP_ENCRYPT as u32, nonce, aad, plaintext)
            .map_err(|_| SealError::Cipher)?;

        let out_len = aad
            .len()
            .checked_add(plaintext.len())
            .and_then(|n| n.checked_add(TAG_LEN))
            .ok_or(SealError::Cipher)?;
        let mut buf = vec![0u8; out_len];

        let read_len = retry_eintr(
            // SAFETY: `op_fd` is valid and `buf` is writable for `buf.len()` bytes.
            || unsafe {
                libc::read(
                    op_fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            },
            |&rc| rc < 0,
        )
        .map_err(|_| SealError::Cipher)?;

        if usize::try_from(read_len).ok() != Some(out_len) {
            return Err(SealError::Cipher);
        }

        Ok(buf.split_off(aad.len()))
    }

    pub(super) fn decrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        let plaintext_len = ciphertext.len().checked_sub(TAG_LEN)?;

        #[allow(clippy::cast_sign_loss)]
        let op_fd = self
            .send_aead_op(libc::ALG_OP_DECRYPT as u32, nonce, aad, ciphertext)
            .ok()?;

        let out_len = aad.len().checked_add(plaintext_len)?;
        let mut buf = Zeroizing::new(vec![0u8; out_len]);

        let read_len = retry_eintr(
            // SAFETY: `op_fd` is valid and `buf` is writable for `buf.len()` bytes.
            || unsafe {
                libc::read(
                    op_fd.as_raw_fd(),
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                )
            },
            |&rc| rc < 0,
        )
        .ok()?;

        if usize::try_from(read_len).ok() != Some(out_len) {
            return None;
        }

        Some(Zeroizing::new(buf[aad.len()..].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_or_skip() -> Option<AfAlgKey> {
        match AfAlgKey::generate() {
            Ok(key) => Some(key),
            Err(AfAlgInitError::Os(err)) => {
                eprintln!("skipping AF_ALG test: {err}");
                None
            }
            Err(AfAlgInitError::Random(err)) => panic!("CSPRNG failed: {err}"),
        }
    }

    #[test]
    fn af_alg_encrypt_decrypt_round_trip_and_rejects_tampering() {
        let Some(key) = generate_or_skip() else {
            return;
        };
        let other_key = generate_or_skip().expect("second AF_ALG key should initialize");

        let nonce = [0x42u8; NONCE_LEN];
        let aad = b"smith-agent-af-alg-test-aad";

        for plaintext in [b"".as_slice(), b"123456".as_slice(), &[0xAB; 256]] {
            let ct = key
                .encrypt(&nonce, aad, plaintext)
                .expect("AF_ALG encrypt should succeed");
            assert_eq!(ct.len(), plaintext.len() + TAG_LEN);

            let decrypted = key
                .decrypt(&nonce, aad, &ct)
                .expect("AF_ALG decrypt should succeed");
            assert_eq!(decrypted.as_slice(), plaintext);

            // Wrong key
            assert!(other_key.decrypt(&nonce, aad, &ct).is_none());

            // Wrong AAD
            assert!(key.decrypt(&nonce, b"wrong-aad", &ct).is_none());

            // Wrong nonce
            let mut bad_nonce = nonce;
            bad_nonce[0] ^= 0x01;
            assert!(key.decrypt(&bad_nonce, aad, &ct).is_none());

            // Tampered ciphertext / tag
            let mut tampered = ct.clone();
            tampered[0] ^= 0x80;
            assert!(key.decrypt(&nonce, aad, &tampered).is_none());
        }

        // Truncated ciphertext shorter than TAG_LEN
        assert!(key.decrypt(&nonce, aad, &[0u8; TAG_LEN - 1]).is_none());
    }
}
