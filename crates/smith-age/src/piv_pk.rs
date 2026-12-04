use std::{cell::Cell, marker::PhantomData, rc::Rc};

use hpke::{
    Deserializable, HpkeError, Serializable,
    kdf::{HkdfSha256, Kdf as KdfTrait},
    kem::{DhP256HkdfSha256, Kem as KemTrait, SharedSecret},
};
use rand::CryptoRng;
use smith_core::card::CardOperationOutcome;
use subtle::ConstantTimeEq;

use crate::{backend::AgePivBackend, error::AgeError, stub::Stub};

/// RFC 9180 §4.1 KEM suite ID for `DHKEM(P-256, HKDF-SHA256)` (`"KEM" || I2OSP(0x0010, 2)`).
const P256_KEM_SUITE_ID: &[u8; 5] = b"KEM\x00\x10";

/// Stand-in HPKE private key backed by a PIV card slot via [`AgePivBackend`].
#[derive(Clone)]
pub(crate) struct PivKemPrivateKey<'a> {
    backend: &'a dyn AgePivBackend,
    rt: &'a tokio::runtime::Handle,
    stub: &'a Stub,
    pk_rm: &'a <DhP256HkdfSha256 as KemTrait>::PublicKey,
    // Smuggles the actual error because we cannot pass it through HpkeError
    error: Rc<Cell<Option<AgeError>>>,
}

impl<'a> PivKemPrivateKey<'a> {
    /// Construct a [`PivKemPrivateKey`] for `stub` with recipient public key `pk_rm`.
    #[must_use]
    pub(crate) fn new(
        backend: &'a dyn AgePivBackend,
        rt: &'a tokio::runtime::Handle,
        stub: &'a Stub,
        pk_rm: &'a <DhP256HkdfSha256 as KemTrait>::PublicKey,
    ) -> Self {
        Self {
            backend,
            rt,
            stub,
            pk_rm,
            error: Rc::new(Cell::new(None)),
        }
    }

    /// Take any structured [`AgeError`] recorded during [`hpke::Kem::decap`].
    #[must_use]
    pub(crate) fn take_error(&self) -> Option<AgeError> {
        self.error.take()
    }
}

impl ConstantTimeEq for PivKemPrivateKey<'_> {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.pk_rm
            .to_bytes()
            .as_slice()
            .ct_eq(other.pk_rm.to_bytes().as_slice())
    }
}

impl Serializable for PivKemPrivateKey<'_> {
    type OutputSize = <<DhP256HkdfSha256 as KemTrait>::PrivateKey as Serializable>::OutputSize;

    fn write_exact(&self, _buf: &mut [u8]) {
        unreachable!("PivKemPrivateKey cannot be serialized")
    }
}

impl Deserializable for PivKemPrivateKey<'_> {
    fn from_bytes(_encoded: &[u8]) -> Result<Self, HpkeError> {
        unreachable!("PivKemPrivateKey cannot be deserialized")
    }
}

/// Decapsulation-only `DHKEM(P-256, HKDF-SHA256)` implementation backed by [`PivKemPrivateKey`].
pub(crate) struct PivDhP256HkdfSha256<'a>(PhantomData<&'a ()>);

impl<'a> KemTrait for PivDhP256HkdfSha256<'a> {
    type PublicKey = <DhP256HkdfSha256 as KemTrait>::PublicKey;
    type PrivateKey = PivKemPrivateKey<'a>;
    type EncappedKey = <DhP256HkdfSha256 as KemTrait>::EncappedKey;
    type NSecret = <DhP256HkdfSha256 as KemTrait>::NSecret;
    const KEM_ID: u16 = <DhP256HkdfSha256 as KemTrait>::KEM_ID;

    fn sk_to_pk(sk: &Self::PrivateKey) -> Self::PublicKey {
        sk.pk_rm.clone()
    }

    fn derive_keypair(_ikm: &[u8]) -> (Self::PrivateKey, Self::PublicKey) {
        unreachable!("derive_keypair is never called during HPKE decapsulation")
    }

    fn decap(
        sk_recip: &Self::PrivateKey,
        pk_sender_id: Option<&Self::PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        assert!(
            pk_sender_id.is_none(),
            "PivDhP256HkdfSha256 only supports OpModeR::Base without sender authentication"
        );

        let enc_bytes = encapped_key.to_bytes();
        let prompt_desc = sk_recip.stub.pin_prompt_description();
        let dh = match sk_recip.rt.block_on(sk_recip.backend.key_agree(
            sk_recip.stub.serial,
            sk_recip.stub.slot,
            enc_bytes.as_slice(),
            Some(&prompt_desc),
            None,
        )) {
            Ok(CardOperationOutcome::Completed(dh)) => dh,
            Ok(CardOperationOutcome::UserCancelled) => {
                sk_recip.error.set(Some(AgeError::UserCancelled));
                return Err(HpkeError::DecapError);
            }
            Ok(CardOperationOutcome::NotFound) => {
                sk_recip.error.set(Some(AgeError::NotFound));
                return Err(HpkeError::DecapError);
            }
            Err(err) => {
                sk_recip.error.set(Some(AgeError::Card(err)));
                return Err(HpkeError::DecapError);
            }
        };

        // RFC 9180 §4.1 DHKEM(P-256, HKDF-SHA256):
        // kem_context = concat(enc, pkRm)
        // shared_secret = ExtractAndExpand(dh, kem_context)
        let pk_rm_bytes = sk_recip.pk_rm.to_bytes();
        let kem_context = [enc_bytes.as_slice(), pk_rm_bytes.as_slice()].concat();

        let mut shared_secret = SharedSecret::<Self>::default();
        if let Err(err) = HkdfSha256::extract_and_expand(
            &*dh,
            P256_KEM_SUITE_ID,
            &kem_context,
            &mut shared_secret.0,
        ) {
            sk_recip.error.set(Some(AgeError::Crypto(format!(
                "DHKEM extract_and_expand failed: {err}"
            ))));
            return Err(HpkeError::DecapError);
        }

        Ok(shared_secret)
    }

    fn encap_with_rng(
        _pk_recip: &Self::PublicKey,
        _sender_id_keypair: Option<(&Self::PrivateKey, &Self::PublicKey)>,
        _csprng: &mut impl CryptoRng,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        unreachable!("encap_with_rng is never called during HPKE decapsulation")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use age_core::{
        format::{FILE_KEY_BYTES, FileKey},
        primitives::{hpke_open, hpke_seal},
        secrecy::ExposeSecret,
    };
    use p256::{SecretKey, ecdh::diffie_hellman, elliptic_curve::sec1::ToSec1Point};
    use rand::RngExt;
    use smith_core::{
        BoxFuture,
        card::{PivCertificateInfo, PivSlot as Slot, Serial},
        pinentry::PinentryEnv,
    };
    use zeroize::Zeroizing;

    use super::*;
    use crate::stub::StubBinding;

    #[derive(Clone, Copy)]
    enum MockOutcome {
        Ok,
        UserCancelled,
        NotFound,
    }

    struct MockPivBackend {
        secret_key: SecretKey,
        outcome: MockOutcome,
        calls: AtomicUsize,
        last_prompt_desc: std::sync::Mutex<Option<String>>,
    }

    impl MockPivBackend {
        fn new(secret_key: SecretKey, outcome: MockOutcome) -> Self {
            Self {
                secret_key,
                outcome,
                calls: AtomicUsize::new(0),
                last_prompt_desc: std::sync::Mutex::new(None),
            }
        }
    }

    impl AgePivBackend for MockPivBackend {
        fn list_certificates(
            &self,
        ) -> BoxFuture<'_, Result<Vec<PivCertificateInfo>, smith_core::Error>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn read_certificate(
            &self,
            _serial: Serial,
            _slot: Slot,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<PivCertificateInfo>, smith_core::Error>>
        {
            Box::pin(async { Ok(CardOperationOutcome::NotFound) })
        }

        fn key_agree(
            &self,
            _serial: Serial,
            _slot: Slot,
            peer_public_key: &[u8],
            prompt_desc: Option<&str>,
            _prompt_env: Option<&PinentryEnv>,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<Zeroizing<[u8; 32]>>, smith_core::Error>>
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.last_prompt_desc.lock().unwrap() = prompt_desc.map(ToOwned::to_owned);
            let peer = peer_public_key.to_vec();
            let outcome = self.outcome;
            let scalar = self.secret_key.to_nonzero_scalar();
            Box::pin(async move {
                match outcome {
                    MockOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
                    MockOutcome::NotFound => Ok(CardOperationOutcome::NotFound),
                    MockOutcome::Ok => {
                        let peer_pk = p256::PublicKey::from_sec1_bytes(&peer).unwrap();
                        let shared = diffie_hellman(scalar, peer_pk.as_affine());
                        Ok(CardOperationOutcome::Completed(Zeroizing::new(
                            (*shared.raw_secret_bytes()).into(),
                        )))
                    }
                }
            })
        }
    }

    fn test_stub() -> Stub {
        Stub::new(
            Serial::new(0x1122_3344).unwrap(),
            Slot::Retired(1),
            StubBinding::Tag([0xAA; 32]),
        )
        .unwrap()
    }

    #[test]
    fn piv_kem_round_trip_and_error_propagation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut raw = [0u8; 32];
        raw[31] = 21;
        let sk = SecretKey::from_slice(&raw).unwrap();
        let pk_recip = <DhP256HkdfSha256 as KemTrait>::PublicKey::from_bytes(
            sk.public_key().to_sec1_point(false).as_bytes(),
        )
        .unwrap();

        let mut rng = rand::rng();
        let file_key = FileKey::init_with_mut(|fk| rng.fill(fk));
        let info = b"age-encryption.org/p256tagv2";
        let (enc, ct) =
            hpke_seal::<DhP256HkdfSha256, _>(&pk_recip, info, file_key.expose_secret(), &mut rng);

        let stub = test_stub();

        // Successful decapsulation
        let ok_backend = MockPivBackend::new(sk.clone(), MockOutcome::Ok);
        let piv_sk = PivKemPrivateKey::new(&ok_backend, rt.handle(), &stub, &pk_recip);
        let pt = hpke_open::<PivDhP256HkdfSha256<'_>>(&enc, &piv_sk, info, &ct).expect("open");
        assert_eq!(pt.expose_secret().len(), FILE_KEY_BYTES);
        assert_eq!(pt.expose_secret(), file_key.expose_secret());
        assert!(piv_sk.take_error().is_none());
        assert_eq!(ok_backend.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            ok_backend.last_prompt_desc.lock().unwrap().as_deref(),
            Some("Please unlock age identity (PIV slot 82 on card 287454020)")
        );

        // UserCancelled propagates via take_error()
        let cancel_backend = MockPivBackend::new(sk.clone(), MockOutcome::UserCancelled);
        let cancel_sk = PivKemPrivateKey::new(&cancel_backend, rt.handle(), &stub, &pk_recip);
        assert!(hpke_open::<PivDhP256HkdfSha256<'_>>(&enc, &cancel_sk, info, &ct).is_err());
        assert!(matches!(
            cancel_sk.take_error(),
            Some(AgeError::UserCancelled)
        ));
        assert_eq!(cancel_backend.calls.load(Ordering::SeqCst), 1);

        // NotFound propagates via take_error()
        let missing_backend = MockPivBackend::new(sk, MockOutcome::NotFound);
        let missing_sk = PivKemPrivateKey::new(&missing_backend, rt.handle(), &stub, &pk_recip);
        assert!(hpke_open::<PivDhP256HkdfSha256<'_>>(&enc, &missing_sk, info, &ct).is_err());
        assert!(matches!(missing_sk.take_error(), Some(AgeError::NotFound)));
        assert_eq!(missing_backend.calls.load(Ordering::SeqCst), 1);
    }
}
