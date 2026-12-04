use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::DecodePublicKey;
use smith_core::{
    BoxFuture,
    card::{
        CardOperationOutcome, PivCard, PivCertificateInfo, PivKeyAlg as KeyAlg, PivSlot as Slot,
        Serial,
    },
    pinentry::PinentryEnv,
};
use x509_cert::{
    Certificate,
    der::{Decode, Encode},
};
use zeroize::Zeroizing;

use crate::error::AgeError;

/// All 20 PIV retired key management slots (`0x82..=0x95`) scanned for age identities.
pub const AGE_PIV_SLOTS: &[Slot] = &[
    Slot::Retired(1),
    Slot::Retired(2),
    Slot::Retired(3),
    Slot::Retired(4),
    Slot::Retired(5),
    Slot::Retired(6),
    Slot::Retired(7),
    Slot::Retired(8),
    Slot::Retired(9),
    Slot::Retired(10),
    Slot::Retired(11),
    Slot::Retired(12),
    Slot::Retired(13),
    Slot::Retired(14),
    Slot::Retired(15),
    Slot::Retired(16),
    Slot::Retired(17),
    Slot::Retired(18),
    Slot::Retired(19),
    Slot::Retired(20),
];

/// Convert a PIV retired slot byte (`0x82..=0x95`) into a [`Slot`].
///
/// Non-retired slots (such as `0x9a`, `0x9c`, `0x9d`, `0x9e`) return `None`.
#[must_use]
pub(crate) const fn retired_slot_from_byte(byte: u8) -> Option<Slot> {
    if byte >= 0x82 && byte <= 0x95 {
        Some(Slot::Retired(byte - 0x81))
    } else {
        None
    }
}

/// Convert a [`Slot`] into its PIV retired slot byte (`0x82..=0x95`).
///
/// Non-retired slots return `None`.
#[must_use]
pub(crate) const fn retired_slot_to_byte(slot: Slot) -> Option<u8> {
    match slot {
        Slot::Retired(n @ 1..=20) => Some(0x81 + n),
        _ => None,
    }
}

/// Async abstraction over PIV certificate discovery and P-256 ECDH key agreement.
pub trait AgePivBackend: Send + Sync {
    /// Scan all 20 PIV retired slots (`0x82..=0x95`) across connected cards.
    fn list_certificates(
        &self,
    ) -> BoxFuture<'_, Result<Vec<PivCertificateInfo>, smith_core::Error>>;

    /// Read the certificate from `slot` on the card matching `serial`.
    fn read_certificate(
        &self,
        serial: Serial,
        slot: Slot,
    ) -> BoxFuture<'_, Result<CardOperationOutcome<PivCertificateInfo>, smith_core::Error>>;

    /// Perform P-256 ECDH key agreement with `peer_public_key` using `slot` on `serial`.
    fn key_agree(
        &self,
        serial: Serial,
        slot: Slot,
        peer_public_key: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> BoxFuture<'_, Result<CardOperationOutcome<Zeroizing<[u8; 32]>>, smith_core::Error>>;

    /// Tear down any cached card sessions when idle.
    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

impl AgePivBackend for PivCard {
    fn list_certificates(
        &self,
    ) -> BoxFuture<'_, Result<Vec<PivCertificateInfo>, smith_core::Error>> {
        Box::pin(async move { self.read_certificates(AGE_PIV_SLOTS).await })
    }

    fn read_certificate(
        &self,
        serial: Serial,
        slot: Slot,
    ) -> BoxFuture<'_, Result<CardOperationOutcome<PivCertificateInfo>, smith_core::Error>> {
        Box::pin(async move { self.read_certificate(serial, slot).await })
    }

    fn key_agree(
        &self,
        serial: Serial,
        slot: Slot,
        peer_public_key: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> BoxFuture<'_, Result<CardOperationOutcome<Zeroizing<[u8; 32]>>, smith_core::Error>> {
        let peer_public_key = peer_public_key.to_vec();
        let prompt_desc = prompt_desc.map(ToOwned::to_owned);
        let prompt_env = prompt_env.cloned();
        Box::pin(async move {
            match self
                .key_agree(
                    slot,
                    KeyAlg::EccP256,
                    serial,
                    &peer_public_key,
                    prompt_desc.as_deref(),
                    prompt_env.as_ref(),
                )
                .await?
            {
                CardOperationOutcome::Completed(dh) => {
                    if dh.len() != 32 {
                        return Err(smith_core::Error::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "unexpected P-256 ECDH shared secret length: {} bytes",
                                dh.len()
                            ),
                        )));
                    }
                    let mut out = Zeroizing::new([0u8; 32]);
                    out.copy_from_slice(&dh);
                    Ok(CardOperationOutcome::Completed(out))
                }
                CardOperationOutcome::UserCancelled => Ok(CardOperationOutcome::UserCancelled),
                CardOperationOutcome::NotFound => Ok(CardOperationOutcome::NotFound),
            }
        })
    }

    fn disconnect(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.disconnect().await;
        })
    }
}

/// Parsed P-256 public key and optional subject metadata extracted from a PIV X.509 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedPivCertificate {
    /// Validated P-256 public key.
    pub public_key: p256::PublicKey,
    /// Compressed 33-byte SEC-1 representation of `public_key`.
    pub compressed_public_key: [u8; 33],
    /// Optional Common Name (`2.5.4.3`) from the certificate subject.
    pub common_name: Option<String>,
    /// Optional formatted subject DN string.
    pub subject: Option<String>,
}

/// Parse a DER-encoded X.509 certificate from a PIV slot, validating that its
/// `SubjectPublicKeyInfo` is a NIST P-256 key and extracting optional subject metadata.
///
/// # Errors
///
/// Returns [`AgeError::InvalidCertificate`] if DER parsing fails or the key is not P-256.
pub fn parse_piv_p256_certificate(cert_der: &[u8]) -> Result<ParsedPivCertificate, AgeError> {
    let cert = Certificate::from_der(cert_der)
        .map_err(|err| AgeError::InvalidCertificate(format!("DER decode failed: {err}")))?;

    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|err| AgeError::InvalidCertificate(format!("SPKI encode failed: {err}")))?;

    let public_key = p256::PublicKey::from_public_key_der(&spki_der)
        .map_err(|err| AgeError::InvalidCertificate(format!("not a P-256 public key: {err}")))?;

    let encoded = public_key.to_sec1_point(true);
    let compressed_public_key: [u8; 33] = encoded
        .as_bytes()
        .try_into()
        .map_err(|_| AgeError::InvalidCertificate("unexpected compressed point length".into()))?;

    let subject_rdn = cert.tbs_certificate().subject();
    let common_name = subject_rdn
        .common_name()
        .ok()
        .flatten()
        .map(|cn| cn.value().into_owned());

    let subject_str = subject_rdn.to_string();
    let subject = if subject_str.is_empty() {
        None
    } else {
        Some(subject_str)
    };

    Ok(ParsedPivCertificate {
        public_key,
        compressed_public_key,
        common_name,
        subject,
    })
}

#[cfg(test)]
mod tests {
    use p256::{SecretKey, pkcs8::EncodePublicKey};
    use x509_cert::{
        der::{Encode, asn1::BitString, oid::ObjectIdentifier},
        name::Name,
        serial_number::SerialNumber,
        spki::AlgorithmIdentifierOwned,
        time::{Time, Validity},
    };

    use super::*;

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(u8::try_from(len).unwrap());
        } else {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
        }
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn retired_slots_cover_0x82_through_0x95() {
        assert_eq!(AGE_PIV_SLOTS.len(), 20);
        for (idx, &slot) in AGE_PIV_SLOTS.iter().enumerate() {
            let expected_byte = 0x82_u8 + u8::try_from(idx).unwrap();
            assert_eq!(retired_slot_to_byte(slot), Some(expected_byte));
            assert_eq!(retired_slot_from_byte(expected_byte), Some(slot));
        }

        for non_retired in [
            Slot::Authentication,
            Slot::Signature,
            Slot::KeyManagement,
            Slot::CardAuthentication,
        ] {
            assert_eq!(retired_slot_to_byte(non_retired), None);
        }
        assert_eq!(retired_slot_from_byte(0x81), None);
        assert_eq!(retired_slot_from_byte(0x96), None);
        assert_eq!(retired_slot_from_byte(0x9A), None);
    }

    #[test]
    fn parse_piv_p256_certificate_extracts_key_and_cn() {
        let mut raw = [0u8; 32];
        raw[31] = 17;
        let sk = SecretKey::from_slice(&raw).unwrap();
        let pk = sk.public_key();
        let spki_der = pk.to_public_key_der().unwrap();

        let subject: Name = "CN=smith-age-test".parse().unwrap();
        let alg_id = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        };
        let validity = Validity::<x509_cert::certificate::Rfc5280>::new(
            Time::UtcTime(
                x509_cert::der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(
                    1_700_000_000,
                ))
                .unwrap(),
            ),
            Time::UtcTime(
                x509_cert::der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_hours(
                    500_000,
                ))
                .unwrap(),
            ),
        );

        let mut tbs_body = Vec::new();
        // [0] EXPLICIT Version::V3 (INTEGER 2)
        tbs_body.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]);
        tbs_body.extend_from_slice(
            &SerialNumber::<x509_cert::certificate::Rfc5280>::new(&[1])
                .unwrap()
                .to_der()
                .unwrap(),
        );
        tbs_body.extend_from_slice(&alg_id.to_der().unwrap());
        tbs_body.extend_from_slice(&subject.to_der().unwrap());
        tbs_body.extend_from_slice(&validity.to_der().unwrap());
        tbs_body.extend_from_slice(&subject.to_der().unwrap());
        tbs_body.extend_from_slice(spki_der.as_bytes());
        let tbs_der = der_tlv(0x30, &tbs_body);

        let mut cert_body = tbs_der;
        cert_body.extend_from_slice(&alg_id.to_der().unwrap());
        cert_body.extend_from_slice(&BitString::from_bytes(&[0u8; 64]).unwrap().to_der().unwrap());
        let cert_der = der_tlv(0x30, &cert_body);

        let parsed = parse_piv_p256_certificate(&cert_der).expect("valid P-256 cert");
        assert_eq!(parsed.public_key, pk);
        assert_eq!(
            parsed.compressed_public_key,
            pk.to_sec1_point(true).as_bytes()
        );
        assert_eq!(parsed.common_name.as_deref(), Some("smith-age-test"));
        assert_eq!(parsed.subject.as_deref(), Some("CN=smith-age-test"));

        assert!(matches!(
            parse_piv_p256_certificate(&[0x30, 0x00]),
            Err(AgeError::InvalidCertificate(_))
        ));
    }
}
