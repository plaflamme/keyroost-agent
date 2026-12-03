use std::{fmt, str::FromStr};

use age_core::format::{FILE_KEY_BYTES, FileKey, Stanza};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use bech32::{Bech32, Hrp, primitives::decode::CheckedHrpstring};
use hkdf::Hkdf;
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable,
    aead::{AeadCtxR, ChaCha20Poly1305},
    kdf::{HkdfSha256, Kdf as KdfTrait},
    kem::{DhP256HkdfSha256, Kem as KemTrait, SharedSecret},
};
use keyroost_piv::Slot;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use rand::CryptoRng;
use sha2::{Digest, Sha256};
use smith_core::{
    card::{CardOperationOutcome, Serial},
    pinentry::PinentryEnv,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{backend::AgePivBackend, error::AgeError};

/// Bech32 human-readable part (HRP) for C2SP `p256tagv2` recipients (`age1tag1...`).
pub const RECIPIENT_HRP: &str = "age1tag";

/// Stanza tag for C2SP `p256tagv2`.
pub const STANZA_TAG: &str = "p256tagv2";

/// HPKE `info` domain-separation string and HKDF-Extract salt for `p256tagv2`.
pub const HPKE_INFO: &[u8] = b"age-encryption.org/p256tagv2";

/// Byte length of the `p256tagv2` stanza tag argument.
pub const TAG_LEN: usize = 4;

/// Byte length of an uncompressed SEC-1 P-256 ephemeral public key (`enc`).
pub const ENC_LEN: usize = 65;

/// Byte length of a `p256tagv2` stanza body (`16B FileKey + 16B Poly1305 tag`).
pub const BODY_LEN: usize = 32;

/// RFC 9180 §4.1 KEM suite ID for `DHKEM(P-256, HKDF-SHA256)` (`"KEM" || I2OSP(0x0010, 2)`).
const P256_KEM_SUITE_ID: &[u8; 5] = b"KEM\x00\x10";

/// C2SP `p256tagv2` recipient (`age1tag1...`) backed by a compressed 33-byte P-256 public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recipient {
    public_key: p256::PublicKey,
    compressed: [u8; 33],
    pk_sha256: [u8; 32],
}

impl Recipient {
    /// Construct a [`Recipient`] from a validated [`p256::PublicKey`].
    #[must_use]
    pub fn from_public_key(public_key: p256::PublicKey) -> Self {
        let compressed_point = public_key.to_sec1_point(true);
        let mut compressed = [0u8; 33];
        compressed.copy_from_slice(compressed_point.as_bytes());
        let pk_sha256: [u8; 32] = Sha256::digest(compressed).into();
        Self {
            public_key,
            compressed,
            pk_sha256,
        }
    }

    /// Parse a 33-byte compressed SEC-1 P-256 public key into a [`Recipient`].
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidRecipient`] if `bytes` is not 33 bytes or not a
    /// valid compressed P-256 curve point.
    pub fn from_compressed_bytes(bytes: &[u8]) -> Result<Self, AgeError> {
        if bytes.len() != 33 {
            return Err(AgeError::InvalidRecipient(format!(
                "expected 33-byte compressed P-256 point, got {} bytes",
                bytes.len()
            )));
        }
        let encoded = p256::Sec1Point::from_bytes(bytes)
            .map_err(|err| AgeError::InvalidRecipient(format!("invalid SEC-1 point: {err}")))?;
        if !encoded.is_compressed() {
            return Err(AgeError::InvalidRecipient(
                "expected compressed P-256 point".into(),
            ));
        }
        let public_key =
            Option::<p256::PublicKey>::from(p256::PublicKey::from_sec1_point(&encoded))
                .ok_or_else(|| AgeError::InvalidRecipient("point is not on P-256 curve".into()))?;
        Ok(Self::from_public_key(public_key))
    }

    /// Returns the underlying [`p256::PublicKey`].
    #[must_use]
    pub const fn public_key(&self) -> &p256::PublicKey {
        &self.public_key
    }

    /// Returns the 33-byte compressed SEC-1 encoding of the public key.
    #[must_use]
    pub const fn compressed_bytes(&self) -> [u8; 33] {
        self.compressed
    }

    /// Returns the 65-byte uncompressed SEC-1 encoding (`0x04 || x || y`) of the public key.
    #[must_use]
    pub fn uncompressed_bytes(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out.copy_from_slice(self.public_key.to_sec1_point(false).as_bytes());
        out
    }

    /// Returns `SHA-256(compressed_33B)`.
    #[must_use]
    pub const fn pk_sha256(&self) -> [u8; 32] {
        self.pk_sha256
    }

    /// Compute the 4-byte `p256tagv2` tag for an encapsulated key `enc_65b`.
    #[must_use]
    pub fn compute_tag(&self, enc_65b: &[u8; ENC_LEN]) -> [u8; TAG_LEN] {
        compute_p256tagv2_tag(&self.pk_sha256, enc_65b)
    }

    /// Wrap an age [`FileKey`] for this recipient as a `p256tagv2` [`Stanza`].
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::Crypto`] if HPKE encapsulation or sealing fails.
    pub fn wrap_file_key(
        &self,
        file_key: &FileKey,
        rng: &mut impl CryptoRng,
    ) -> Result<Stanza, AgeError> {
        use age_core::secrecy::ExposeSecret;

        let pk_recip =
            <DhP256HkdfSha256 as KemTrait>::PublicKey::from_bytes(&self.uncompressed_bytes())
                .map_err(|err| AgeError::Crypto(format!("invalid HPKE P-256 pubkey: {err}")))?;

        let (encapped_key, mut sender_ctx) = hpke::setup_sender_with_rng::<
            ChaCha20Poly1305,
            HkdfSha256,
            DhP256HkdfSha256,
        >(&OpModeS::Base, &pk_recip, HPKE_INFO, rng)
        .map_err(|err| AgeError::Crypto(format!("HPKE setup_sender failed: {err}")))?;

        let enc_bytes = encapped_key.to_bytes();
        let enc_65b: [u8; ENC_LEN] = enc_bytes
            .as_slice()
            .try_into()
            .map_err(|_| AgeError::Crypto("unexpected HPKE enc length".into()))?;

        let body = sender_ctx
            .seal(file_key.expose_secret(), b"")
            .map_err(|err| AgeError::Crypto(format!("HPKE seal failed: {err}")))?;

        let tag = self.compute_tag(&enc_65b);

        Ok(Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![STANDARD_NO_PAD.encode(tag), STANDARD_NO_PAD.encode(enc_65b)],
            body,
        })
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hrp = Hrp::parse_unchecked(RECIPIENT_HRP);
        let encoded =
            bech32::encode::<Bech32>(hrp, &self.compressed).expect("valid HRP and 33-byte payload");
        f.write_str(&encoded)
    }
}

impl FromStr for Recipient {
    type Err = AgeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parsed = CheckedHrpstring::new::<Bech32>(s)
            .map_err(|err| AgeError::InvalidRecipient(format!("invalid Bech32: {err}")))?;
        let expected_hrp = Hrp::parse_unchecked(RECIPIENT_HRP);
        if parsed.hrp() != expected_hrp {
            return Err(AgeError::InvalidRecipient(format!(
                "unexpected recipient HRP '{}'",
                parsed.hrp()
            )));
        }
        let data: Vec<u8> = parsed.byte_iter().collect();
        Self::from_compressed_bytes(&data)
    }
}

/// Validated `p256tagv2` stanza fields parsed prior to any tag check or card I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedP256TagStanza {
    /// 4-byte lookup tag from `args[0]`.
    pub tag: [u8; TAG_LEN],
    /// 65-byte uncompressed SEC-1 P-256 ephemeral public key from `args[1]`.
    pub enc: [u8; ENC_LEN],
    /// 32-byte HPKE ciphertext body.
    pub body: [u8; BODY_LEN],
}

impl ParsedP256TagStanza {
    /// Parse and structurally validate a [`Stanza`] as `p256tagv2`.
    ///
    /// Enforces `tag == "p256tagv2"`, `args.len() == 2`, canonical unpadded
    /// base64 for both arguments (4 bytes and 65 bytes), valid uncompressed
    /// P-256 point in `args[1]`, and `body.len() == 32` before any hardware or
    /// HPKE operations are attempted.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidStanza`] if any structural or encoding check fails.
    pub fn parse(stanza: &Stanza) -> Result<Self, AgeError> {
        if stanza.tag != STANZA_TAG {
            return Err(AgeError::InvalidStanza(format!(
                "expected stanza tag '{STANZA_TAG}', got '{}'",
                stanza.tag
            )));
        }
        if stanza.args.len() != 2 {
            return Err(AgeError::InvalidStanza(format!(
                "expected 2 stanza arguments, got {}",
                stanza.args.len()
            )));
        }
        if stanza.body.len() != BODY_LEN {
            return Err(AgeError::InvalidStanza(format!(
                "expected {BODY_LEN}-byte stanza body, got {} bytes",
                stanza.body.len()
            )));
        }

        let tag_vec = STANDARD_NO_PAD
            .decode(&stanza.args[0])
            .map_err(|err| AgeError::InvalidStanza(format!("invalid base64 tag arg: {err}")))?;
        let tag: [u8; TAG_LEN] = tag_vec.try_into().map_err(|v: Vec<u8>| {
            AgeError::InvalidStanza(format!(
                "expected {TAG_LEN}-byte tag, got {} bytes",
                v.len()
            ))
        })?;

        let enc_vec = STANDARD_NO_PAD
            .decode(&stanza.args[1])
            .map_err(|err| AgeError::InvalidStanza(format!("invalid base64 enc arg: {err}")))?;
        let enc: [u8; ENC_LEN] = enc_vec.try_into().map_err(|v: Vec<u8>| {
            AgeError::InvalidStanza(format!(
                "expected {ENC_LEN}-byte enc key, got {} bytes",
                v.len()
            ))
        })?;

        // Validate that `enc` is an uncompressed (0x04) point on the P-256 curve.
        let encoded_enc = p256::Sec1Point::from_bytes(enc)
            .map_err(|err| AgeError::InvalidStanza(format!("invalid enc point: {err}")))?;
        if encoded_enc.is_compressed() {
            return Err(AgeError::InvalidStanza(
                "enc key must be an uncompressed P-256 point".into(),
            ));
        }
        let valid_point = bool::from(p256::PublicKey::from_sec1_point(&encoded_enc).is_some());
        if !valid_point {
            return Err(AgeError::InvalidStanza(
                "enc key is not a valid point on P-256".into(),
            ));
        }

        let mut body = [0u8; BODY_LEN];
        body.copy_from_slice(&stanza.body);

        Ok(Self { tag, enc, body })
    }
}

/// Compute the 4-byte `p256tagv2` tag:
/// `HKDF-Extract-SHA256(salt = b"age-encryption.org/p256tagv2", ikm = enc_65B || pk_sha256_32B)[..4]`.
#[must_use]
pub fn compute_p256tagv2_tag(pk_sha256: &[u8; 32], enc_65b: &[u8; ENC_LEN]) -> [u8; TAG_LEN] {
    let mut ikm = [0u8; ENC_LEN + 32];
    ikm[..ENC_LEN].copy_from_slice(enc_65b);
    ikm[ENC_LEN..].copy_from_slice(pk_sha256);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(HPKE_INFO), &ikm);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&prk[..TAG_LEN]);
    tag
}

/// Constant-time comparison of two 4-byte `p256tagv2` tags.
#[must_use]
pub fn tag_matches(expected_tag: &[u8; TAG_LEN], stanza_tag: &[u8; TAG_LEN]) -> bool {
    bool::from(expected_tag.ct_eq(stanza_tag))
}

/// Unwrap a `p256tagv2` stanza using an [`AgePivBackend`] for hardware ECDH.
///
/// Enforces stanza validation and constant-time tag matching before calling
/// [`AgePivBackend::key_agree`].
///
/// # Errors
///
/// Returns [`AgeError::InvalidStanza`] for malformed stanzas,
/// [`AgeError::TagMismatch`] if the 4-byte tag does not match `recipient`,
/// [`AgeError::UserCancelled`] or [`AgeError::NotFound`] from the card outcome,
/// [`AgeError::Card`] for transport/PIN errors, or [`AgeError::Crypto`] if
/// HPKE decryption fails.
pub async fn unwrap_p256tagv2_stanza(
    backend: &dyn AgePivBackend,
    serial: Serial,
    slot: Slot,
    recipient: &Recipient,
    stanza: &Stanza,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<FileKey, AgeError> {
    let parsed = ParsedP256TagStanza::parse(stanza)?;

    let expected_tag = recipient.compute_tag(&parsed.enc);
    if !tag_matches(&expected_tag, &parsed.tag) {
        return Err(AgeError::TagMismatch);
    }

    let dh = match backend
        .key_agree(serial, slot, &parsed.enc, prompt_desc, prompt_env)
        .await?
    {
        CardOperationOutcome::Completed(dh) => dh,
        CardOperationOutcome::UserCancelled => return Err(AgeError::UserCancelled),
        CardOperationOutcome::NotFound => return Err(AgeError::NotFound),
    };

    if dh.len() != 32 {
        return Err(AgeError::Crypto(format!(
            "unexpected P-256 ECDH shared secret length: {} bytes",
            dh.len()
        )));
    }

    // RFC 9180 §4.1 DHKEM(P-256, HKDF-SHA256):
    // kem_context = concat(enc, pkRm)
    // shared_secret = ExtractAndExpand(dh, kem_context)
    let pk_rm = recipient.uncompressed_bytes();
    let mut kem_context = [0u8; ENC_LEN + ENC_LEN];
    kem_context[..ENC_LEN].copy_from_slice(&parsed.enc);
    kem_context[ENC_LEN..].copy_from_slice(&pk_rm);

    let mut shared_secret = SharedSecret::<DhP256HkdfSha256>::default();
    HkdfSha256::extract_and_expand(&dh, P256_KEM_SUITE_ID, &kem_context, &mut shared_secret.0)
        .map_err(|err| AgeError::Crypto(format!("DHKEM extract_and_expand failed: {err}")))?;

    let mut receiver_ctx: AeadCtxR<ChaCha20Poly1305, HkdfSha256, DhP256HkdfSha256> =
        HkdfSha256::combine_secrets(&OpModeR::Base, shared_secret, HPKE_INFO).into();

    let plaintext = Zeroizing::new(
        receiver_ctx
            .open(&parsed.body, b"")
            .map_err(|err| AgeError::Crypto(format!("HPKE open failed: {err}")))?,
    );

    if plaintext.len() != FILE_KEY_BYTES {
        return Err(AgeError::Crypto(format!(
            "unexpected unwrapped file key length: {} bytes",
            plaintext.len()
        )));
    }

    Ok(FileKey::init_with_mut(|fk| {
        fk.copy_from_slice(&plaintext);
    }))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use age_core::secrecy::ExposeSecret;
    use hpke::{single_shot_open, single_shot_seal_with_rng};
    use p256::{SecretKey, ecdh::diffie_hellman};
    use rand::RngExt;
    use smith_core::BoxFuture;

    use super::*;

    fn clone_stanza(s: &Stanza) -> Stanza {
        Stanza {
            tag: s.tag.clone(),
            args: s.args.clone(),
            body: s.body.clone(),
        }
    }

    struct MockPivBackend {
        secret_key: SecretKey,
        expected_serial: Serial,
        expected_slot: Slot,
        outcome: MockOutcome,
        key_agree_calls: AtomicUsize,
    }

    #[derive(Clone, Copy)]
    enum MockOutcome {
        Ok,
        UserCancelled,
        NotFound,
    }

    impl MockPivBackend {
        fn new(secret_key: SecretKey, serial: Serial, slot: Slot) -> Self {
            Self {
                secret_key,
                expected_serial: serial,
                expected_slot: slot,
                outcome: MockOutcome::Ok,
                key_agree_calls: AtomicUsize::new(0),
            }
        }

        fn with_outcome(mut self, outcome: MockOutcome) -> Self {
            self.outcome = outcome;
            self
        }

        fn calls(&self) -> usize {
            self.key_agree_calls.load(Ordering::SeqCst)
        }
    }

    impl AgePivBackend for MockPivBackend {
        fn list_certificates(
            &self,
        ) -> BoxFuture<'_, Result<Vec<smith_core::card::PivCertificateInfo>, smith_core::Error>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn read_certificate(
            &self,
            _serial: Serial,
            _slot: Slot,
        ) -> BoxFuture<
            '_,
            Result<CardOperationOutcome<smith_core::card::PivCertificateInfo>, smith_core::Error>,
        > {
            Box::pin(async { Ok(CardOperationOutcome::NotFound) })
        }

        fn key_agree(
            &self,
            serial: Serial,
            slot: Slot,
            peer_public_key: &[u8],
            _prompt_desc: Option<&str>,
            _prompt_env: Option<&PinentryEnv>,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<Zeroizing<Vec<u8>>>, smith_core::Error>>
        {
            self.key_agree_calls.fetch_add(1, Ordering::SeqCst);
            let peer = peer_public_key.to_vec();
            let outcome = self.outcome;
            let matches_target = serial == self.expected_serial && slot == self.expected_slot;
            let scalar = self.secret_key.to_nonzero_scalar();
            Box::pin(async move {
                match outcome {
                    MockOutcome::UserCancelled => return Ok(CardOperationOutcome::UserCancelled),
                    MockOutcome::NotFound => return Ok(CardOperationOutcome::NotFound),
                    MockOutcome::Ok => {}
                }
                if !matches_target {
                    return Ok(CardOperationOutcome::NotFound);
                }
                let peer_pk = p256::PublicKey::from_sec1_bytes(&peer).map_err(|err| {
                    smith_core::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid peer point: {err}"),
                    ))
                })?;
                let shared = diffie_hellman(scalar, peer_pk.as_affine());
                Ok(CardOperationOutcome::Completed(Zeroizing::new(
                    shared.raw_secret_bytes().to_vec(),
                )))
            })
        }
    }

    fn test_keypair(seed_byte: u8) -> (SecretKey, Recipient) {
        let mut raw = [0u8; 32];
        raw[31] = seed_byte;
        let sk = SecretKey::from_slice(&raw).expect("non-zero scalar");
        let recipient = Recipient::from_public_key(sk.public_key());
        (sk, recipient)
    }

    fn test_file_key() -> FileKey {
        let mut rng = rand::rng();
        FileKey::init_with_mut(|fk| rng.fill(fk))
    }

    #[test]
    fn recipient_bech32_round_trip_and_prefix() {
        let (_sk, recipient) = test_keypair(7);
        let encoded = recipient.to_string();
        assert!(
            encoded.starts_with("age1tag1"),
            "expected age1tag1... prefix, got {encoded}"
        );
        assert_eq!(encoded, encoded.to_ascii_lowercase());

        let decoded: Recipient = encoded.parse().expect("valid age1tag1 recipient");
        assert_eq!(decoded, recipient);
        assert_eq!(decoded.compressed_bytes(), recipient.compressed_bytes());
        assert_eq!(decoded.pk_sha256(), recipient.pk_sha256());

        // Reject wrong HRP
        let wrong =
            bech32::encode::<Bech32>(Hrp::parse_unchecked("age"), &recipient.compressed_bytes())
                .unwrap();
        assert!(matches!(
            wrong.parse::<Recipient>(),
            Err(AgeError::InvalidRecipient(_))
        ));

        // Reject wrong payload length
        let short =
            bech32::encode::<Bech32>(Hrp::parse_unchecked(RECIPIENT_HRP), &[0x02; 32]).unwrap();
        assert!(matches!(
            short.parse::<Recipient>(),
            Err(AgeError::InvalidRecipient(_))
        ));
    }

    #[tokio::test]
    async fn wrap_and_unwrap_round_trip_with_mock_backend_and_hpke_interop() {
        let (sk, recipient) = test_keypair(42);
        let serial = Serial::new(0x1122_3344).unwrap();
        let slot = Slot::Retired(3);
        let backend = MockPivBackend::new(sk.clone(), serial, slot);

        let file_key = test_file_key();
        let mut rng = rand::rng();
        let stanza = recipient.wrap_file_key(&file_key, &mut rng).expect("wrap");

        assert_eq!(stanza.tag, STANZA_TAG);
        assert_eq!(stanza.args.len(), 2);
        assert_eq!(stanza.body.len(), BODY_LEN);

        // 1. Unwrap via our hardware-ECDH adapter
        let unwrapped =
            unwrap_p256tagv2_stanza(&backend, serial, slot, &recipient, &stanza, None, None)
                .await
                .expect("unwrap");
        assert_eq!(unwrapped.expose_secret(), file_key.expose_secret());
        assert_eq!(backend.calls(), 1);

        // 2. Interop check: standard `hpke` crate one-shot open decrypts our wrapped stanza
        let parsed = ParsedP256TagStanza::parse(&stanza).expect("parse");
        let hpke_sk =
            <DhP256HkdfSha256 as KemTrait>::PrivateKey::from_bytes(&sk.to_bytes()).unwrap();
        let encapped =
            <DhP256HkdfSha256 as KemTrait>::EncappedKey::from_bytes(&parsed.enc).unwrap();
        let opened = single_shot_open::<ChaCha20Poly1305, HkdfSha256, DhP256HkdfSha256>(
            &OpModeR::Base,
            &hpke_sk,
            &encapped,
            HPKE_INFO,
            &parsed.body,
            b"",
        )
        .expect("standard hpke open should succeed");
        assert_eq!(opened.as_slice(), file_key.expose_secret());

        // 3. Interop check: standard `hpke` one-shot seal can be unwrapped by our backend
        let recip_hpke_pk =
            <DhP256HkdfSha256 as KemTrait>::PublicKey::from_bytes(&recipient.uncompressed_bytes())
                .unwrap();
        let (enc2, ct2) =
            single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, DhP256HkdfSha256>(
                &OpModeS::Base,
                &recip_hpke_pk,
                HPKE_INFO,
                file_key.expose_secret(),
                b"",
                &mut rng,
            )
            .expect("standard hpke seal");
        let enc2_65: [u8; ENC_LEN] = enc2.to_bytes().as_slice().try_into().unwrap();
        let tag2 = recipient.compute_tag(&enc2_65);
        let stanza2 = Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![
                STANDARD_NO_PAD.encode(tag2),
                STANDARD_NO_PAD.encode(enc2_65),
            ],
            body: ct2,
        };
        let unwrapped2 =
            unwrap_p256tagv2_stanza(&backend, serial, slot, &recipient, &stanza2, None, None)
                .await
                .expect("unwrap standard hpke seal");
        assert_eq!(unwrapped2.expose_secret(), file_key.expose_secret());
        assert_eq!(backend.calls(), 2);
    }

    #[tokio::test]
    async fn tag_mismatch_never_calls_backend_key_agree() {
        let (sk, recipient) = test_keypair(9);
        let (_other_sk, other_recipient) = test_keypair(10);
        let serial = Serial::new(0xDEAD_BEEF).unwrap();
        let slot = Slot::Retired(1);
        let backend = MockPivBackend::new(sk, serial, slot);

        let file_key = test_file_key();
        let mut rng = rand::rng();
        let stanza = other_recipient
            .wrap_file_key(&file_key, &mut rng)
            .expect("wrap");

        let err = unwrap_p256tagv2_stanza(&backend, serial, slot, &recipient, &stanza, None, None)
            .await
            .err()
            .expect("must fail with tag mismatch");
        assert!(matches!(err, AgeError::TagMismatch));
        assert_eq!(backend.calls(), 0, "hardware key_agree must not be called");
    }

    #[test]
    fn stanza_validation_rejects_malformed_inputs() {
        let (_sk, recipient) = test_keypair(11);
        let file_key = test_file_key();
        let mut rng = rand::rng();
        let valid = recipient.wrap_file_key(&file_key, &mut rng).unwrap();

        // Wrong stanza tag
        let mut wrong_tag = clone_stanza(&valid);
        wrong_tag.tag = "X25519".into();
        assert!(matches!(
            ParsedP256TagStanza::parse(&wrong_tag),
            Err(AgeError::InvalidStanza(_))
        ));

        // Wrong arg counts (0, 1, 3)
        for args in [vec![], vec![valid.args[0].clone()], {
            let mut v = valid.args.clone();
            v.push("extra".into());
            v
        }] {
            let mut s = clone_stanza(&valid);
            s.args = args;
            assert!(matches!(
                ParsedP256TagStanza::parse(&s),
                Err(AgeError::InvalidStanza(_))
            ));
        }

        // Body length != 32 (31 and 33)
        let mut short_body = clone_stanza(&valid);
        short_body.body.pop();
        assert!(matches!(
            ParsedP256TagStanza::parse(&short_body),
            Err(AgeError::InvalidStanza(_))
        ));

        let mut long_body = clone_stanza(&valid);
        long_body.body.push(0);
        assert!(matches!(
            ParsedP256TagStanza::parse(&long_body),
            Err(AgeError::InvalidStanza(_))
        ));

        // Padded base64 in args[0]
        let mut padded_tag = clone_stanza(&valid);
        padded_tag.args[0].push_str("==");
        assert!(matches!(
            ParsedP256TagStanza::parse(&padded_tag),
            Err(AgeError::InvalidStanza(_))
        ));

        // Non-canonical trailing bits in base64 (4 bytes = 6 base64 chars; last char encodes 2 bits)
        // 'B' (index 1) has non-zero trailing bits compared to 'A' (index 0) for 4-byte encoding
        let mut non_canonical = clone_stanza(&valid);
        let zero_tag_b64 = STANDARD_NO_PAD.encode([0u8; 4]);
        assert_eq!(zero_tag_b64, "AAAAAA");
        non_canonical.args[0] = "AAAAAB".into();
        assert!(matches!(
            ParsedP256TagStanza::parse(&non_canonical),
            Err(AgeError::InvalidStanza(_))
        ));

        // Wrong tag length (3 bytes / 5 bytes)
        let mut short_tag_arg = clone_stanza(&valid);
        short_tag_arg.args[0] = STANDARD_NO_PAD.encode([1u8; 3]);
        assert!(matches!(
            ParsedP256TagStanza::parse(&short_tag_arg),
            Err(AgeError::InvalidStanza(_))
        ));
        let mut long_tag_arg = clone_stanza(&valid);
        long_tag_arg.args[0] = STANDARD_NO_PAD.encode([1u8; 5]);
        assert!(matches!(
            ParsedP256TagStanza::parse(&long_tag_arg),
            Err(AgeError::InvalidStanza(_))
        ));

        // Wrong enc length (33B compressed, 64B, 66B)
        let mut compressed_enc = clone_stanza(&valid);
        compressed_enc.args[1] = STANDARD_NO_PAD.encode(recipient.compressed_bytes());
        assert!(matches!(
            ParsedP256TagStanza::parse(&compressed_enc),
            Err(AgeError::InvalidStanza(_))
        ));

        let mut enc_64 = clone_stanza(&valid);
        enc_64.args[1] = STANDARD_NO_PAD.encode([0x04; 64]);
        assert!(matches!(
            ParsedP256TagStanza::parse(&enc_64),
            Err(AgeError::InvalidStanza(_))
        ));

        let mut enc_66 = clone_stanza(&valid);
        enc_66.args[1] = STANDARD_NO_PAD.encode([0x04; 66]);
        assert!(matches!(
            ParsedP256TagStanza::parse(&enc_66),
            Err(AgeError::InvalidStanza(_))
        ));

        // Invalid 65-byte point (not on curve)
        let mut off_curve = valid;
        off_curve.args[1] = STANDARD_NO_PAD.encode([0x04; 65]);
        assert!(matches!(
            ParsedP256TagStanza::parse(&off_curve),
            Err(AgeError::InvalidStanza(_))
        ));
    }

    #[tokio::test]
    async fn backend_user_cancelled_and_not_found_propagate() {
        let (sk, recipient) = test_keypair(21);
        let serial = Serial::new(0x5566_7788).unwrap();
        let slot = Slot::Retired(2);
        let file_key = test_file_key();
        let mut rng = rand::rng();
        let stanza = recipient.wrap_file_key(&file_key, &mut rng).unwrap();

        let cancelled_backend =
            MockPivBackend::new(sk.clone(), serial, slot).with_outcome(MockOutcome::UserCancelled);
        let err = unwrap_p256tagv2_stanza(
            &cancelled_backend,
            serial,
            slot,
            &recipient,
            &stanza,
            None,
            None,
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(err, AgeError::UserCancelled));
        assert_eq!(cancelled_backend.calls(), 1);

        let not_found_backend =
            MockPivBackend::new(sk, serial, slot).with_outcome(MockOutcome::NotFound);
        let err = unwrap_p256tagv2_stanza(
            &not_found_backend,
            serial,
            slot,
            &recipient,
            &stanza,
            None,
            None,
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(err, AgeError::NotFound));
        assert_eq!(not_found_backend.calls(), 1);
    }
}
