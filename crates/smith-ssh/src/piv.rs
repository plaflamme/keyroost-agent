use keyroost_piv::x509::{SigHash, X509Error};
use sha2::Digest;
use ssh_agent_lib::{
    proto::{Identity, PublicCredential},
    ssh_key::{
        Algorithm, HashAlg, Mpint, Signature,
        public::{EcdsaPublicKey, Ed25519PublicKey, KeyData, RsaPublicKey},
        sec1::EncodedPoint,
    },
};

use smith_core::{
    card::{
        CardFilter, CardOperationOutcome, PivCard, PivKeyAlg as KeyAlg, PivKeyInfo,
        PivPublicKey as PublicKey, PivSlot as Slot, Serial,
    },
    pinentry::Applet,
};

use crate::{backend::SshApplet, error::SshError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PivCachedIdentity {
    slot: Slot,
    key_alg: KeyAlg,
    serial: Serial,
}

/// Check whether any PIV applet matching `filter` has at least one usable SSH identity.
///
/// # Errors
///
/// Returns an error if communicating with PC/SC fails.
pub fn probe_identities(filter: &CardFilter, slots: Option<&[Slot]>) -> Result<bool, SshError> {
    let keys = PivCard::list_keys_ephemeral(filter, slots)?;
    Ok(keys.into_iter().any(|key| key_to_identity(key).is_ok()))
}

#[ssh_agent_lib::async_trait]
impl SshApplet for PivCard {
    type Meta = PivCachedIdentity;

    fn name(&self) -> &'static str {
        "PIV"
    }

    async fn disconnect(&self) {
        PivCard::disconnect(self).await;
    }

    async fn list_identities(
        &self,
        refresh: bool,
    ) -> Result<Vec<(Identity, Self::Meta)>, SshError> {
        let keys = if refresh {
            self.refresh_and_list_keys().await?
        } else {
            self.list_keys().await?
        };
        Ok(keys_to_identities(keys))
    }

    async fn sign_with_meta(
        &self,
        meta: &Self::Meta,
        _check_serial: bool,
        data: &[u8],
        rsa_sig_hash: Option<HashAlg>,
    ) -> Result<CardOperationOutcome<Signature>, SshError> {
        let Some(prepared) = prepare_sign_input(meta.key_alg, data)? else {
            return Ok(CardOperationOutcome::NotFound);
        };
        match self
            .sign_raw(meta.slot, meta.key_alg, meta.serial, &prepared, None, None)
            .await?
        {
            CardOperationOutcome::Completed(raw_sig) => {
                let signature = encode_signature(meta.key_alg, &raw_sig, rsa_sig_hash)?;
                Ok(CardOperationOutcome::Completed(signature))
            }
            CardOperationOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
            CardOperationOutcome::NotFound => Ok(CardOperationOutcome::NotFound),
        }
    }
}

fn keys_to_identities(keys: Vec<PivKeyInfo>) -> Vec<(Identity, PivCachedIdentity)> {
    let mut identities = Vec::new();
    for key in keys {
        let slot = key.slot;
        match key_to_identity(key) {
            Ok(pair) => {
                tracing::info!("found usable identity on slot {:?}", slot);
                identities.push(pair);
            }
            Err(err) => {
                tracing::warn!("failed to configure slot {slot:?} as PIV identity: {err}");
            }
        }
    }
    identities
}

fn key_to_identity(key: PivKeyInfo) -> Result<(Identity, PivCachedIdentity), SshError> {
    let credential = ssh_public_credentials(key.key_alg, key.public_key)?;
    let comment = format!(
        "{}:{}:{:02X}",
        Applet::Piv.format_serial(key.serial),
        Applet::Piv.keyinfo_name(),
        key.slot.key_ref()
    );
    let identity = Identity {
        credential,
        comment,
    };
    let meta = PivCachedIdentity {
        slot: key.slot,
        key_alg: key.key_alg,
        serial: key.serial,
    };
    Ok((identity, meta))
}

fn prepare_sign_input(key_alg: KeyAlg, data: &[u8]) -> Result<Option<Vec<u8>>, SshError> {
    let sig_hash = match keyroost_piv::x509::signature_hash(key_alg) {
        Ok(sig_hash) => sig_hash,
        Err(X509Error::UnsupportedAlgorithm) => return Ok(None),
        Err(other) => return Err(SshError::other(other)),
    };

    let prepared = match sig_hash {
        SigHash::Sha256 => sha2::Sha256::digest(data).to_vec(),
        SigHash::Sha384 => sha2::Sha384::digest(data).to_vec(),
        SigHash::Sha512 => sha2::Sha512::digest(data).to_vec(),
        SigHash::None => data.to_vec(),
    };
    Ok(Some(prepared))
}

fn encode_signature(
    key_alg: KeyAlg,
    signature: &[u8],
    rsa_sig_hash: Option<HashAlg>,
) -> Result<Signature, SshError> {
    match key_alg {
        KeyAlg::EccP256 => Ok(Signature::try_from(
            ecdsa::Signature::<p256::NistP256>::from_der(signature)?,
        )?),
        KeyAlg::EccP384 => Ok(Signature::try_from(
            ecdsa::Signature::<p384::NistP384>::from_der(signature)?,
        )?),
        KeyAlg::EccP521 => Ok(Signature::try_from(
            ecdsa::Signature::<p521::NistP521>::from_der(signature)?,
        )?),
        KeyAlg::Ed25519 => Ok(Signature::new(Algorithm::Ed25519, signature.to_vec())?),
        KeyAlg::Rsa1024 | KeyAlg::Rsa2048 | KeyAlg::Rsa3072 | KeyAlg::Rsa4096 => {
            let signature = match rsa_sig_hash {
                Some(HashAlg::Sha256) => sha2::Sha256::digest(signature).to_vec(),
                Some(HashAlg::Sha512) => sha2::Sha512::digest(signature).to_vec(),
                None => signature.to_vec(),
                Some(other) => {
                    return Err(SshError::other(format!(
                        "Unsupported RSA hash algorithm {other}"
                    )));
                }
            };
            Ok(Signature::new(
                Algorithm::Rsa { hash: rsa_sig_hash },
                signature,
            )?)
        }
        KeyAlg::X25519 => Err(SshError::other("Unsupported signature algorithm X25519")),
    }
}

fn ssh_public_credentials(
    key_alg: KeyAlg,
    public_key: PublicKey,
) -> Result<PublicCredential, SshError> {
    let key_data = match public_key {
        PublicKey::Rsa { modulus, exponent } => KeyData::Rsa(RsaPublicKey {
            n: Mpint::from_positive_bytes(&modulus)?,
            e: Mpint::from_positive_bytes(&exponent)?,
        }),
        PublicKey::Ecc { point } => match key_alg {
            KeyAlg::EccP256 => {
                KeyData::Ecdsa(EcdsaPublicKey::NistP256(EncodedPoint::from_bytes(&point)?))
            }
            KeyAlg::EccP384 => {
                KeyData::Ecdsa(EcdsaPublicKey::NistP384(EncodedPoint::from_bytes(&point)?))
            }
            KeyAlg::EccP521 => {
                KeyData::Ecdsa(EcdsaPublicKey::NistP521(EncodedPoint::from_bytes(&point)?))
            }
            KeyAlg::Ed25519 => KeyData::Ed25519(Ed25519PublicKey::try_from(point.as_slice())?),
            KeyAlg::Rsa1024 | KeyAlg::Rsa2048 | KeyAlg::Rsa3072 | KeyAlg::Rsa4096 => {
                return Err(SshError::other(format!(
                    "Invalid KeyAlg {key_alg:?} and for PublicKey::Ecc"
                )));
            }
            KeyAlg::X25519 => {
                return Err(SshError::SshKey(
                    ssh_agent_lib::ssh_key::Error::AlgorithmUnknown,
                ));
            }
        },
    };
    Ok(PublicCredential::Key(key_data))
}

#[cfg(test)]
mod tests {
    use super::{PivKeyInfo, key_to_identity, ssh_public_credentials};
    use smith_core::card::Serial;
    use smith_core::card::{PivKeyAlg as KeyAlg, PivPublicKey as PublicKey, PivSlot as Slot};
    use ssh_agent_lib::{proto::PublicCredential, ssh_key::public::KeyData};

    #[test]
    fn rsa_public_key_with_msb_set_encodes_as_positive_mpint() {
        let mut modulus = vec![0x80; 256];
        modulus[255] = 0x01;
        let cred = ssh_public_credentials(
            KeyAlg::Rsa2048,
            PublicKey::Rsa {
                modulus: modulus.clone(),
                exponent: vec![0x01, 0x00, 0x01],
            },
        )
        .unwrap();

        let PublicCredential::Key(KeyData::Rsa(rsa)) = cred else {
            panic!("expected RSA key data");
        };
        assert_eq!(rsa.n.as_bytes()[0], 0x00);
        assert_eq!(rsa.n.as_positive_bytes(), Some(modulus.as_slice()));
        assert_eq!(
            rsa.e.as_positive_bytes(),
            Some([0x01, 0x00, 0x01].as_slice())
        );
    }

    #[test]
    fn key_to_identity_formats_piv_coordinates() {
        for (slot, expected_slot) in [
            (Slot::Authentication, "9A"),
            (Slot::Signature, "9C"),
            (Slot::KeyManagement, "9D"),
            (Slot::CardAuthentication, "9E"),
            (Slot::retired(1).unwrap(), "82"),
        ] {
            let info = PivKeyInfo {
                slot,
                key_alg: KeyAlg::Ed25519,
                public_key: PublicKey::Ecc {
                    point: vec![0x11; 32],
                },
                serial: Serial::new(87_654_321).unwrap(),
            };
            let (identity, meta) = key_to_identity(info).unwrap();
            assert_eq!(identity.comment, format!("87654321:piv:{expected_slot}"));
            assert_eq!(meta.serial, Serial::new(87_654_321).unwrap());
        }
    }
}
