//! Core C2SP `age` tagged recipient (`p256tagv2`) cryptography, identity stub
//! encoding, and PIV smart-card backend abstractions for `smith-agent`.

pub mod backend;
pub mod error;
pub mod p256tag;
pub mod stub;

pub use backend::{
    AGE_PIV_SLOTS, AgePivBackend, ParsedPivCertificate, parse_piv_p256_certificate,
    retired_slot_from_byte, retired_slot_to_byte,
};
pub use error::AgeError;
pub use p256tag::{
    BODY_LEN, ENC_LEN, HPKE_INFO, ParsedP256TagStanza, RECIPIENT_HRP, Recipient, STANZA_TAG,
    TAG_LEN, compute_p256tagv2_tag, tag_matches, unwrap_p256tagv2_stanza,
};
pub use stub::{IDENTITY_HRP, PLUGIN_NAME, STUB_V1_LEN, STUB_VERSION_P256TAGV2, Stub, StubBinding};
