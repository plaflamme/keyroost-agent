//! Core C2SP `age` tagged recipient (`p256tagv2`) cryptography, identity stub
//! encoding, PIV smart-card backend abstractions, and the [`AgeAgent`] Unix-socket
//! server for `smith-agent`.

pub mod backend;
pub mod error;
pub mod p256tag;
pub mod plugin;
pub mod query;
pub mod stub;

use std::{io, sync::Arc};

use smith_core::{BoxFuture, ProtocolAgent, card::PivCard, idle::IdleTracker};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    runtime::Handle,
    task::spawn_blocking,
};
use tracing::{debug, warn};

pub use backend::{
    AGE_PIV_SLOTS, AgePivBackend, ParsedPivCertificate, parse_piv_p256_certificate,
    retired_slot_from_byte, retired_slot_to_byte,
};
pub use error::AgeError;
pub use p256tag::{
    BODY_LEN, ENC_LEN, HPKE_INFO, ParsedP256TagStanza, RECIPIENT_HRP, Recipient, STANZA_TAG,
    TAG_LEN, compute_p256tagv2_tag, tag_matches, unwrap_p256tagv2_stanza,
};
pub use plugin::{AgeIdentityPlugin, AgeRecipientPlugin};
use plugin::{run_identity_v1, run_recipient_v1};
pub use query::{export_identities, list_recipients, parse_identity_query};
pub use stub::{IDENTITY_HRP, PLUGIN_NAME, STUB_V1_LEN, STUB_VERSION_P256TAGV2, Stub, StubBinding};

const MAX_HEADER_LEN: usize = 1024;

/// Unix-socket `age` protocol frontend serving both the C2SP `age-plugin` protocol
/// (`recipient-v1`, `identity-v1`) and read-only CLI queries (`list`, `list all`, `identity`).
#[derive(Clone)]
pub struct AgeAgent {
    backend: Arc<dyn AgePivBackend>,
    idle_tracker: IdleTracker,
}

impl AgeAgent {
    /// Construct an [`AgeAgent`] backed by any [`AgePivBackend`].
    #[must_use]
    pub fn new(backend: Arc<dyn AgePivBackend>, idle_tracker: IdleTracker) -> Self {
        Self {
            backend,
            idle_tracker,
        }
    }

    /// Construct an [`AgeAgent`] backed by a [`PivCard`].
    #[must_use]
    pub fn from_piv(piv: PivCard, idle_tracker: IdleTracker) -> Self {
        Self::new(Arc::new(piv), idle_tracker)
    }
}

impl ProtocolAgent for AgeAgent {
    fn serve(&self, listener: UnixListener) -> BoxFuture<'static, Result<(), io::Error>> {
        let agent = self.clone();
        Box::pin(async move {
            loop {
                let (stream, _) = listener.accept().await?;
                let conn_agent = agent.clone();
                tokio::spawn(async move {
                    if let Err(err) = handle_connection(conn_agent, stream).await {
                        warn!(error = %err, "age-agent connection failed");
                    }
                });
            }
        })
    }

    fn reset_on_idle(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.backend.disconnect().await;
        })
    }
}

async fn read_header_line(stream: &mut UnixStream) -> io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(64);
    loop {
        match stream.read_u8().await {
            Ok(b'\n') => break,
            Ok(byte) => {
                if buf.len() >= MAX_HEADER_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "command header exceeds maximum length",
                    ));
                }
                buf.push(byte);
            }
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && buf.is_empty() => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        }
    }

    if buf.last() == Some(&b'\r') {
        buf.pop();
    }

    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "command header is not UTF-8"))
}

async fn write_response_and_shutdown(mut stream: UnixStream, body: &str) -> io::Result<()> {
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

async fn handle_connection(agent: AgeAgent, mut stream: UnixStream) -> io::Result<()> {
    agent.idle_tracker.record_activity();

    let Some(header) = read_header_line(&mut stream).await? else {
        return Ok(());
    };

    debug!(command = %header.split_whitespace().next().unwrap_or(""), "age-agent request");

    match header.as_str() {
        "recipient-v1" => {
            let std_stream = stream.into_std()?;
            std_stream.set_nonblocking(false)?;
            let backend = Arc::clone(&agent.backend);
            let rt = Handle::current();
            spawn_blocking(move || {
                let res = run_recipient_v1(
                    &std_stream,
                    &std_stream,
                    AgeRecipientPlugin::new(backend, rt),
                );
                let _ = std_stream.shutdown(std::net::Shutdown::Both);
                res
            })
            .await
            .map_err(io::Error::other)??;
            agent.idle_tracker.record_activity();
        }
        "identity-v1" => {
            let std_stream = stream.into_std()?;
            std_stream.set_nonblocking(false)?;
            let backend = Arc::clone(&agent.backend);
            let rt = Handle::current();
            spawn_blocking(move || {
                let res = run_identity_v1(
                    &std_stream,
                    &std_stream,
                    AgeIdentityPlugin::new(backend, rt),
                );
                let _ = std_stream.shutdown(std::net::Shutdown::Both);
                res
            })
            .await
            .map_err(io::Error::other)??;
            agent.idle_tracker.record_activity();
        }
        "list" => {
            let output = list_recipients(&*agent.backend, false)
                .await
                .map_err(io::Error::other)?;
            write_response_and_shutdown(stream, &output).await?;
            agent.idle_tracker.record_activity();
        }
        "list all" => {
            let output = list_recipients(&*agent.backend, true)
                .await
                .map_err(io::Error::other)?;
            write_response_and_shutdown(stream, &output).await?;
            agent.idle_tracker.record_activity();
        }
        line if line == "identity" || line.starts_with("identity ") => {
            let args = line.strip_prefix("identity").unwrap_or("").trim();
            let (serial, slot) = parse_identity_query(args)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
            let output = export_identities(&*agent.backend, serial, slot)
                .await
                .map_err(io::Error::other)?;
            write_response_and_shutdown(stream, &output).await?;
            agent.idle_tracker.record_activity();
        }
        _ => {
            warn!("unknown age-agent command header");
            let _ = stream.shutdown().await;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use age_core::format::{FILE_KEY_BYTES, FileKey, Stanza};
    use age_core::secrecy::ExposeSecret;
    use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
    use p256::{SecretKey, ecdh::diffie_hellman, pkcs8::EncodePublicKey};
    use smith_core::{
        card::{
            CardOperationOutcome, PivCertificateInfo, PivPinPolicy as PinPolicy, PivSlot as Slot,
            PivTouchPolicy as TouchPolicy, Serial,
        },
        pinentry::PinentryEnv,
    };
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use x509_cert::{
        der::{Encode, asn1::BitString, oid::ObjectIdentifier},
        name::Name,
        serial_number::SerialNumber,
        spki::AlgorithmIdentifierOwned,
        time::{Time, Validity},
    };
    use zeroize::Zeroizing;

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

    fn build_p256_cert_der(public_key: &p256::PublicKey, cn: &str) -> Vec<u8> {
        let spki_der = public_key.to_public_key_der().unwrap();
        let subject: Name = format!("CN={cn}").parse().unwrap();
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
        der_tlv(0x30, &cert_body)
    }

    struct MockSlot {
        serial: Serial,
        slot: Slot,
        secret_key: SecretKey,
        cert_der: Vec<u8>,
    }

    struct MockAgeBackend {
        slots: Vec<MockSlot>,
        read_cert_calls: AtomicUsize,
        key_agree_calls: AtomicUsize,
    }

    impl MockAgeBackend {
        fn new(slots: Vec<MockSlot>) -> Self {
            Self {
                slots,
                read_cert_calls: AtomicUsize::new(0),
                key_agree_calls: AtomicUsize::new(0),
            }
        }
    }

    impl AgePivBackend for MockAgeBackend {
        fn list_certificates(
            &self,
        ) -> BoxFuture<'_, Result<Vec<PivCertificateInfo>, smith_core::Error>> {
            let infos = self
                .slots
                .iter()
                .map(|s| PivCertificateInfo {
                    slot: s.slot,
                    serial: s.serial,
                    cert_der: s.cert_der.clone(),
                    pin_policy: Some(PinPolicy::Once),
                    touch_policy: Some(TouchPolicy::Never),
                })
                .collect();
            Box::pin(async move { Ok(infos) })
        }

        fn read_certificate(
            &self,
            serial: Serial,
            slot: Slot,
        ) -> BoxFuture<'_, Result<CardOperationOutcome<PivCertificateInfo>, smith_core::Error>>
        {
            self.read_cert_calls.fetch_add(1, Ordering::SeqCst);
            let found = self
                .slots
                .iter()
                .find(|s| s.serial == serial && s.slot == slot)
                .map(|s| PivCertificateInfo {
                    slot: s.slot,
                    serial: s.serial,
                    cert_der: s.cert_der.clone(),
                    pin_policy: Some(PinPolicy::Once),
                    touch_policy: Some(TouchPolicy::Never),
                });
            Box::pin(async move {
                Ok(match found {
                    Some(info) => CardOperationOutcome::Completed(info),
                    None => CardOperationOutcome::NotFound,
                })
            })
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
            let peer_bytes = peer_public_key.to_vec();
            let secret = self
                .slots
                .iter()
                .find(|s| s.serial == serial && s.slot == slot)
                .map(|s| s.secret_key.clone());
            Box::pin(async move {
                let Some(secret) = secret else {
                    return Ok(CardOperationOutcome::NotFound);
                };
                let peer_pk = p256::PublicKey::from_sec1_bytes(&peer_bytes).unwrap();
                let shared = diffie_hellman(secret.to_nonzero_scalar(), peer_pk.as_affine());
                Ok(CardOperationOutcome::Completed(Zeroizing::new(
                    shared.raw_secret_bytes().to_vec(),
                )))
            })
        }
    }

    fn spawn_test_agent(
        backend: Arc<MockAgeBackend>,
    ) -> (TempDir, std::path::PathBuf, IdleTracker) {
        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("age.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let tracker = IdleTracker::new();
        let agent = AgeAgent::new(backend, tracker.clone());
        tokio::spawn(async move {
            let _ = agent.serve(listener).await;
        });
        (dir, sock_path, tracker)
    }

    fn make_mock_slot(seed: u8, serial_num: u128, slot: Slot, cn: &str) -> MockSlot {
        let mut scalar = [0u8; 32];
        scalar[31] = seed;
        let secret_key = SecretKey::from_slice(&scalar).unwrap();
        let cert_der = build_p256_cert_der(&secret_key.public_key(), cn);
        MockSlot {
            serial: Serial::new(serial_num).unwrap(),
            slot,
            secret_key,
            cert_der,
        }
    }

    async fn read_plugin_stanza(reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>) -> Stanza {
        let mut header = String::new();
        let n = reader.read_line(&mut header).await.unwrap();
        assert!(n > 0, "unexpected EOF reading stanza header");
        let rest = header.trim_end_matches('\n').strip_prefix("-> ").unwrap();
        let mut parts = rest.split(' ');
        let tag = parts.next().unwrap().to_owned();
        let args: Vec<String> = parts.map(ToOwned::to_owned).collect();

        let mut body = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let b64 = line.trim_end_matches('\n');
            if b64.len() == 64 {
                body.extend_from_slice(&STANDARD_NO_PAD.decode(b64).unwrap());
            } else {
                if !b64.is_empty() {
                    body.extend_from_slice(&STANDARD_NO_PAD.decode(b64).unwrap());
                }
                break;
            }
        }
        Stanza { tag, args, body }
    }

    async fn write_plugin_stanza(
        writer: &mut tokio::net::unix::OwnedWriteHalf,
        tag: &str,
        args: &[&str],
        body: &[u8],
    ) {
        let mut msg = format!("-> {tag}");
        for arg in args {
            msg.push(' ');
            msg.push_str(arg);
        }
        msg.push('\n');
        let b64 = STANDARD_NO_PAD.encode(body);
        for chunk in b64.as_bytes().chunks(64) {
            msg.push_str(std::str::from_utf8(chunk).unwrap());
            msg.push('\n');
        }
        if b64.len().is_multiple_of(64) {
            msg.push('\n');
        }
        writer.write_all(msg.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
    }

    #[tokio::test]
    async fn e2e_recipient_and_identity_v1_round_trip_over_unix_socket() {
        let slot1 = make_mock_slot(11, 1001, Slot::Retired(1), "alice-age");
        let slot2 = make_mock_slot(22, 1002, Slot::Retired(2), "bob-age");
        let recip1 = Recipient::from_public_key(slot1.secret_key.public_key());
        let recip2 = Recipient::from_public_key(slot2.secret_key.public_key());
        let stub1 = Stub::new(
            slot1.serial,
            slot1.slot,
            StubBinding::Tag(recip1.pk_sha256()),
        )
        .unwrap();
        let stub2 = Stub::new(
            slot2.serial,
            slot2.slot,
            StubBinding::Tag(recip2.pk_sha256()),
        )
        .unwrap();

        let backend = Arc::new(MockAgeBackend::new(vec![slot1, slot2]));
        let (_dir, sock_path, tracker) = spawn_test_agent(Arc::clone(&backend));

        let file_key_bytes = [0x42u8; FILE_KEY_BYTES];
        let mut activity_rx = tokio::spawn({
            let tracker = tracker.clone();
            async move {
                tracker.wait_for_activity().await;
            }
        });
        tokio::task::yield_now().await;

        // 1. Wrap via recipient-v1 using both age1tag1... recipient and AGE-PLUGIN-SMITH-AGENT-1... identity.
        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (rx, mut tx) = stream.into_split();
        let mut rx = BufReader::new(rx);

        tx.write_all(b"recipient-v1\n").await.unwrap();
        let recip1_str = recip1.to_string();
        let stub2_str = stub2.to_string();
        write_plugin_stanza(&mut tx, "add-recipient", &[&recip1_str], &[]).await;
        write_plugin_stanza(&mut tx, "add-identity", &[&stub2_str], &[]).await;
        write_plugin_stanza(&mut tx, "wrap-file-key", &[], &file_key_bytes).await;
        write_plugin_stanza(&mut tx, "done", &[], &[]).await;

        // Expect `labels` command, reply `ok`.
        let labels_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(labels_cmd.tag, "labels");
        write_plugin_stanza(&mut tx, "ok", &[], &[]).await;

        // Expect two `recipient-stanza` commands, reply `ok` to each.
        let mut wrapped_stanzas = Vec::new();
        for _ in 0..2 {
            let cmd = read_plugin_stanza(&mut rx).await;
            assert_eq!(cmd.tag, "recipient-stanza");
            assert_eq!(cmd.args[0], "0");
            let inner = Stanza {
                tag: cmd.args[1].clone(),
                args: cmd.args[2..].to_vec(),
                body: cmd.body,
            };
            assert!(ParsedP256TagStanza::parse(&inner).is_ok());
            wrapped_stanzas.push(inner);
            write_plugin_stanza(&mut tx, "ok", &[], &[]).await;
        }
        let done_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(done_cmd.tag, "done");

        // Verify IdleTracker observed activity.
        tokio::time::timeout(std::time::Duration::from_secs(1), &mut activity_rx)
            .await
            .unwrap()
            .unwrap();

        // 2. Unwrap via identity-v1 using stub1 over Unix socket.
        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (rx, mut tx) = stream.into_split();
        let mut rx = BufReader::new(rx);

        tx.write_all(b"identity-v1\n").await.unwrap();
        let stub1_str = stub1.to_string();
        write_plugin_stanza(&mut tx, "add-identity", &[&stub1_str], &[]).await;
        for s in &wrapped_stanzas {
            let mut meta = vec!["0", s.tag.as_str()];
            for arg in &s.args {
                meta.push(arg.as_str());
            }
            write_plugin_stanza(&mut tx, "recipient-stanza", &meta, &s.body).await;
        }
        write_plugin_stanza(&mut tx, "done", &[], &[]).await;

        let fk_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(fk_cmd.tag, "file-key");
        assert_eq!(fk_cmd.args, vec!["0"]);
        assert_eq!(fk_cmd.body, file_key_bytes);
        write_plugin_stanza(&mut tx, "ok", &[], &[]).await;

        let done_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(done_cmd.tag, "done");
        assert_eq!(backend.key_agree_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn e2e_identity_v1_tag_mismatch_skips_hardware_calls() {
        let slot1 = make_mock_slot(11, 1001, Slot::Retired(1), "alice-age");
        let other = make_mock_slot(99, 9999, Slot::Retired(3), "other-age");
        let recip1 = Recipient::from_public_key(slot1.secret_key.public_key());
        let recip_other = Recipient::from_public_key(other.secret_key.public_key());
        let stub1 = Stub::new(
            slot1.serial,
            slot1.slot,
            StubBinding::Tag(recip1.pk_sha256()),
        )
        .unwrap();

        let backend = Arc::new(MockAgeBackend::new(vec![slot1]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(Arc::clone(&backend));

        let fk = FileKey::init_with_mut(|b| b.copy_from_slice(&[0x77; FILE_KEY_BYTES]));
        let non_matching_stanza = recip_other.wrap_file_key(&fk, &mut rand::rng()).unwrap();
        assert_ne!(fk.expose_secret(), &[0u8; FILE_KEY_BYTES]);

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (rx, mut tx) = stream.into_split();
        let mut rx = BufReader::new(rx);

        tx.write_all(b"identity-v1\n").await.unwrap();
        let stub1_str = stub1.to_string();
        write_plugin_stanza(&mut tx, "add-identity", &[&stub1_str], &[]).await;
        write_plugin_stanza(
            &mut tx,
            "recipient-stanza",
            &["0", "X25519", "abc"],
            &[1, 2, 3],
        )
        .await;
        let mut meta = vec!["0", non_matching_stanza.tag.as_str()];
        for arg in &non_matching_stanza.args {
            meta.push(arg.as_str());
        }
        write_plugin_stanza(
            &mut tx,
            "recipient-stanza",
            &meta,
            &non_matching_stanza.body,
        )
        .await;
        write_plugin_stanza(&mut tx, "done", &[], &[]).await;

        let done_cmd = read_plugin_stanza(&mut rx).await;
        assert_eq!(done_cmd.tag, "done");
        assert_eq!(backend.read_cert_calls.load(Ordering::SeqCst), 0);
        assert_eq!(backend.key_agree_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn e2e_list_and_identity_queries_over_unix_socket() {
        async fn query(sock_path: &std::path::Path, cmd: &str) -> String {
            let mut stream = UnixStream::connect(sock_path).await.unwrap();
            stream.write_all(cmd.as_bytes()).await.unwrap();
            let mut out = String::new();
            stream.read_to_string(&mut out).await.unwrap();
            out
        }

        let slot1 = make_mock_slot(11, 1001, Slot::Retired(1), "alice-age");
        let slot2 = make_mock_slot(22, 1002, Slot::Retired(2), "bob-age");
        let recip1 = Recipient::from_public_key(slot1.secret_key.public_key()).to_string();
        let recip2 = Recipient::from_public_key(slot2.secret_key.public_key()).to_string();
        let stub1 = Stub::new(
            slot1.serial,
            slot1.slot,
            StubBinding::Tag(Recipient::from_public_key(slot1.secret_key.public_key()).pk_sha256()),
        )
        .unwrap()
        .to_string();
        let stub2 = Stub::new(
            slot2.serial,
            slot2.slot,
            StubBinding::Tag(Recipient::from_public_key(slot2.secret_key.public_key()).pk_sha256()),
        )
        .unwrap()
        .to_string();

        let backend = Arc::new(MockAgeBackend::new(vec![slot1, slot2]));
        let (_dir, sock_path, _tracker) = spawn_test_agent(backend);

        let listed = query(&sock_path, "list\n").await;
        assert!(listed.contains(&recip1));
        assert!(listed.contains(&recip2));
        assert!(listed.contains("Serial: 1001, Slot: 0x82"));

        let listed_all = query(&sock_path, "list all\n").await;
        assert_eq!(listed, listed_all);

        let all_ids = query(&sock_path, "identity\n").await;
        assert!(all_ids.contains(&stub1));
        assert!(all_ids.contains(&stub2));

        let filtered_serial = query(&sock_path, "identity serial=1001\n").await;
        assert!(filtered_serial.contains(&stub1));
        assert!(!filtered_serial.contains(&stub2));

        let filtered_slot = query(&sock_path, "identity slot=83\n").await;
        assert!(!filtered_slot.contains(&stub1));
        assert!(filtered_slot.contains(&stub2));

        let filtered_both = query(&sock_path, "identity serial=1002 slot=0x83\n").await;
        assert!(filtered_both.contains(&stub2));
        assert!(!filtered_both.contains(&stub1));

        let unknown = query(&sock_path, "bogus-cmd\n").await;
        assert_eq!(unknown, "");
    }
}
