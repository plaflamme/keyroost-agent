use std::{
    collections::{HashMap, HashSet},
    io::{self, BufRead, BufReader, Read, Write},
    sync::Arc,
};

use age_core::{
    format::{FileKey, Stanza, is_arbitrary_string},
    primitives::bech32_decode,
    secrecy::{ExposeSecret, SecretSlice, SecretString, zeroize::Zeroizing},
};
use age_plugin::{
    Callbacks,
    identity::{self, IdentityPluginV1},
    recipient::{self, RecipientPluginV1},
};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use smith_core::card::{CardOperationOutcome, Serial};
use subtle::ConstantTimeEq;

use crate::{
    backend::{AgePivBackend, parse_piv_p256_certificate, retired_slot_to_byte},
    error::AgeError,
    p256tag::{
        ParsedP256TagStanza, Recipient, STANZA_TAG, compute_p256tagv2_tag, tag_matches,
        unwrap_p256tagv2_stanza,
    },
    stub::{PLUGIN_NAME, Stub, StubBinding},
};

const PLUGIN_RECIPIENT_PREFIX: &str = "age1";
const PLUGIN_IDENTITY_PREFIX: &str = "AGE-PLUGIN-";

const ADD_RECIPIENT: &str = "add-recipient";
const ADD_IDENTITY: &str = "add-identity";
const WRAP_FILE_KEY: &str = "wrap-file-key";
const EXTENSION_LABELS: &str = "extension-labels";
const RECIPIENT_STANZA: &str = "recipient-stanza";
const LABELS: &str = "labels";

const COMMAND_DONE: &str = "done";
const RESPONSE_OK: &str = "ok";
const RESPONSE_FAIL: &str = "fail";
const RESPONSE_UNSUPPORTED: &str = "unsupported";

const STANZA_BODY_BYTES_PER_LINE: usize = 48;
const STANZA_BODY_COLUMNS_PER_LINE: usize = 64;

/// `age-plugin` `recipient-v1` implementation backed by [`AgePivBackend`].
pub struct AgeRecipientPlugin {
    backend: Arc<dyn AgePivBackend>,
    rt: tokio::runtime::Handle,
    recipients: Vec<Recipient>,
}

impl AgeRecipientPlugin {
    /// Construct a new recipient plugin handler using `backend` and `rt` for async PIV calls.
    #[must_use]
    pub fn new(backend: Arc<dyn AgePivBackend>, rt: tokio::runtime::Handle) -> Self {
        Self {
            backend,
            rt,
            recipients: Vec::new(),
        }
    }
}

impl RecipientPluginV1 for AgeRecipientPlugin {
    fn add_recipient(
        &mut self,
        index: usize,
        plugin_name: &str,
        bytes: &[u8],
    ) -> Result<(), recipient::Error> {
        if plugin_name != "tag" {
            return Err(recipient::Error::Recipient {
                index,
                message: format!("unsupported recipient plugin '{plugin_name}'"),
            });
        }

        let recipient =
            Recipient::from_compressed_bytes(bytes).map_err(|err| recipient::Error::Recipient {
                index,
                message: err.to_string(),
            })?;
        self.recipients.push(recipient);
        Ok(())
    }

    fn add_identity(
        &mut self,
        index: usize,
        plugin_name: &str,
        bytes: &[u8],
    ) -> Result<(), recipient::Error> {
        if plugin_name != PLUGIN_NAME {
            return Err(recipient::Error::Identity {
                index,
                message: format!("unsupported identity plugin '{plugin_name}'"),
            });
        }

        let stub = Stub::from_bytes(bytes).map_err(|err| recipient::Error::Identity {
            index,
            message: err.to_string(),
        })?;
        let StubBinding::Tag(expected_tag) = stub.binding;

        let outcome = self
            .rt
            .block_on(self.backend.read_certificate(stub.serial, stub.slot))
            .map_err(|err| recipient::Error::Identity {
                index,
                message: err.to_string(),
            })?;

        let cert = match outcome {
            CardOperationOutcome::Completed(cert) => cert,
            CardOperationOutcome::NotFound => {
                return Err(recipient::Error::Identity {
                    index,
                    message: "smart card or PIV slot not found".into(),
                });
            }
            CardOperationOutcome::UserCancelled => {
                return Err(recipient::Error::Identity {
                    index,
                    message: "PIN entry cancelled by user".into(),
                });
            }
        };

        let parsed = parse_piv_p256_certificate(&cert.cert_der).map_err(|err| {
            recipient::Error::Identity {
                index,
                message: err.to_string(),
            }
        })?;
        let recipient = Recipient::from_public_key(parsed.public_key);

        if !bool::from(recipient.pk_sha256().ct_eq(&expected_tag)) {
            return Err(recipient::Error::Identity {
                index,
                message: "PIV slot certificate public key does not match identity stub".into(),
            });
        }

        self.recipients.push(recipient);
        Ok(())
    }

    fn labels(&mut self) -> HashSet<String> {
        HashSet::new()
    }

    fn wrap_file_keys(
        &mut self,
        file_keys: Vec<FileKey>,
        _callbacks: impl Callbacks<recipient::Error>,
    ) -> io::Result<Result<Vec<Vec<Stanza>>, Vec<recipient::Error>>> {
        let mut rng = rand::rng();
        let mut wrapped_files = Vec::with_capacity(file_keys.len());
        let mut errors = Vec::new();

        for file_key in &file_keys {
            let mut stanzas = Vec::with_capacity(self.recipients.len());
            for recipient in &self.recipients {
                match recipient.wrap_file_key(file_key, &mut rng) {
                    Ok(stanza) => stanzas.push(stanza),
                    Err(err) => errors.push(recipient::Error::Internal {
                        message: err.to_string(),
                    }),
                }
            }
            wrapped_files.push(stanzas);
        }

        if errors.is_empty() {
            Ok(Ok(wrapped_files))
        } else {
            Ok(Err(errors))
        }
    }
}

/// `age-plugin` `identity-v1` implementation backed by [`AgePivBackend`].
pub struct AgeIdentityPlugin {
    backend: Arc<dyn AgePivBackend>,
    rt: tokio::runtime::Handle,
    stubs: Vec<(usize, Stub)>,
}

impl AgeIdentityPlugin {
    /// Construct a new identity plugin handler using `backend` and `rt` for async PIV calls.
    #[must_use]
    pub fn new(backend: Arc<dyn AgePivBackend>, rt: tokio::runtime::Handle) -> Self {
        Self {
            backend,
            rt,
            stubs: Vec::new(),
        }
    }

    fn resolve_stub_recipient(
        &self,
        stub: &Stub,
        cache: &mut HashMap<(Serial, u8), Result<Recipient, String>>,
    ) -> Result<Recipient, String> {
        let slot_byte = retired_slot_to_byte(stub.slot)
            .ok_or_else(|| "slot is not a PIV retired slot".to_owned())?;
        let key = (stub.serial, slot_byte);

        if let Some(cached) = cache.get(&key) {
            return cached.clone();
        }

        let StubBinding::Tag(expected_tag) = stub.binding;
        let result = match self
            .rt
            .block_on(self.backend.read_certificate(stub.serial, stub.slot))
        {
            Ok(CardOperationOutcome::Completed(cert)) => parse_piv_p256_certificate(&cert.cert_der)
                .map(|parsed| Recipient::from_public_key(parsed.public_key))
                .map_err(|err| err.to_string())
                .and_then(|recipient| {
                    if bool::from(recipient.pk_sha256().ct_eq(&expected_tag)) {
                        Ok(recipient)
                    } else {
                        Err("PIV slot certificate public key does not match identity stub".into())
                    }
                }),
            Ok(CardOperationOutcome::NotFound) => Err("smart card or PIV slot not found".into()),
            Ok(CardOperationOutcome::UserCancelled) => Err("PIN entry cancelled by user".into()),
            Err(err) => Err(err.to_string()),
        };

        cache.insert(key, result.clone());
        result
    }
}

impl IdentityPluginV1 for AgeIdentityPlugin {
    fn add_identity(
        &mut self,
        index: usize,
        plugin_name: &str,
        bytes: &[u8],
    ) -> Result<(), identity::Error> {
        if plugin_name != PLUGIN_NAME {
            return Err(identity::Error::Identity {
                index,
                message: format!("unsupported identity plugin '{plugin_name}'"),
            });
        }

        let stub = Stub::from_bytes(bytes).map_err(|err| identity::Error::Identity {
            index,
            message: err.to_string(),
        })?;
        self.stubs.push((index, stub));
        Ok(())
    }

    fn unwrap_file_keys(
        &mut self,
        files: Vec<Vec<Stanza>>,
        _callbacks: impl Callbacks<identity::Error>,
    ) -> io::Result<HashMap<usize, Result<FileKey, Vec<identity::Error>>>> {
        let mut results = HashMap::new();
        let mut cert_cache: HashMap<(Serial, u8), Result<Recipient, String>> = HashMap::new();

        for (file_index, stanzas) in files.into_iter().enumerate() {
            let mut file_errors = Vec::new();
            let mut unwrapped: Option<FileKey> = None;
            let mut user_cancelled = false;

            for (stanza_index, stanza) in stanzas.iter().enumerate() {
                if stanza.tag != STANZA_TAG {
                    continue;
                }

                let parsed = match ParsedP256TagStanza::parse(stanza) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        file_errors.push(identity::Error::Stanza {
                            file_index,
                            stanza_index,
                            message: err.to_string(),
                        });
                        continue;
                    }
                };

                // Filter candidate stubs using the 4-byte tag before any smart-card I/O.
                let matching_stubs: Vec<(usize, Stub)> = self
                    .stubs
                    .iter()
                    .filter(|(_, stub)| {
                        let StubBinding::Tag(stub_tag) = stub.binding;
                        let expected_tag = compute_p256tagv2_tag(&stub_tag, &parsed.enc);
                        tag_matches(&expected_tag, &parsed.tag)
                    })
                    .copied()
                    .collect();

                for (stub_index, stub) in matching_stubs {
                    let recipient = match self.resolve_stub_recipient(&stub, &mut cert_cache) {
                        Ok(recipient) => recipient,
                        Err(message) => {
                            file_errors.push(identity::Error::Identity {
                                index: stub_index,
                                message,
                            });
                            continue;
                        }
                    };

                    match self.rt.block_on(unwrap_p256tagv2_stanza(
                        &*self.backend,
                        stub.serial,
                        stub.slot,
                        &recipient,
                        stanza,
                        None,
                        None,
                    )) {
                        Ok(file_key) => {
                            unwrapped = Some(file_key);
                            break;
                        }
                        Err(AgeError::UserCancelled) => {
                            file_errors.push(identity::Error::Identity {
                                index: stub_index,
                                message: "PIN entry cancelled by user".into(),
                            });
                            user_cancelled = true;
                            break;
                        }
                        Err(AgeError::NotFound) => {
                            file_errors.push(identity::Error::Identity {
                                index: stub_index,
                                message: "smart card or PIV slot not found".into(),
                            });
                        }
                        Err(err) => {
                            file_errors.push(identity::Error::Stanza {
                                file_index,
                                stanza_index,
                                message: err.to_string(),
                            });
                        }
                    }
                }

                if unwrapped.is_some() || user_cancelled {
                    break;
                }
            }

            if let Some(file_key) = unwrapped {
                results.insert(file_index, Ok(file_key));
            } else if !file_errors.is_empty() {
                results.insert(file_index, Err(file_errors));
            }
        }

        Ok(results)
    }
}

/// Run the C2SP `age-plugin` `recipient-v1` state machine over arbitrary `Read`/`Write` streams.
///
/// # Errors
///
/// Returns an `io::Error` if reading from `reader` or writing to `writer` fails,
/// or if the peer sends malformed plugin protocol stanzas.
pub fn run_recipient_v1<R: Read, W: Write>(
    reader: R,
    writer: W,
    mut plugin: impl RecipientPluginV1,
) -> io::Result<()> {
    let mut conn = IoConnection::new(reader, writer);

    let (recipients, identities, file_keys, labels_supported) =
        receive_recipient_phase1(&mut conn)?;

    let recipients = parse_bech32_items(
        recipients,
        |hrp| {
            hrp.strip_prefix(PLUGIN_RECIPIENT_PREFIX)
                .map(ToOwned::to_owned)
        },
        |index| recipient::Error::Recipient {
            index,
            message: "Invalid recipient encoding".to_owned(),
        },
        |index, plugin_name, bytes| {
            let bytes = Zeroizing::new(bytes);
            plugin.add_recipient(index, plugin_name, &bytes)
        },
    );

    let identities = parse_bech32_items(
        identities,
        parse_identity_hrp,
        |index| recipient::Error::Identity {
            index,
            message: "Invalid identity encoding".to_owned(),
        },
        |index, plugin_name, bytes| {
            let bytes = SecretSlice::from(bytes);
            plugin.add_identity(index, plugin_name, bytes.expose_secret())
        },
    );

    let required_labels = plugin.labels();
    let labels = validate_labels(labels_supported, required_labels);

    let result = (|| -> io::Result<()> {
        let (expected_stanzas, file_keys, labels) =
            match (recipients, identities, file_keys, labels) {
                (Ok(r), Ok(i), Ok(f), Ok(l)) => (r + i, f, l),
                (r, i, f, l) => {
                    for error in r
                        .err()
                        .into_iter()
                        .chain(i.err())
                        .chain(f.err())
                        .chain(l.err())
                        .flatten()
                    {
                        send_recipient_error(&mut conn, &error)?;
                    }
                    return Ok(());
                }
            };

        let label_refs: Vec<&str> = labels.iter().map(String::as_str).collect();
        let _ = conn.bidir_command(LABELS, &label_refs, &[])?;

        match plugin.wrap_file_keys(file_keys, IoRecipientCallbacks(&mut conn))? {
            Ok(files) => {
                for (file_index, stanzas) in files.into_iter().enumerate() {
                    if stanzas.len() < expected_stanzas {
                        return Err(io::Error::other(
                            "recipient plugin returned fewer stanzas than expected",
                        ));
                    }
                    let idx_str = file_index.to_string();
                    for stanza in stanzas {
                        conn.bidir_stanza(RECIPIENT_STANZA, &[&idx_str], &stanza)?
                            .map_err(|e| io::Error::other(format!("unexpected error: {e}")))?;
                    }
                }
            }
            Err(errors) => {
                for error in errors {
                    send_recipient_error(&mut conn, &error)?;
                }
            }
        }

        Ok(())
    })();

    result?;
    conn.done()
}

/// Run the C2SP `age-plugin` `identity-v1` state machine over arbitrary `Read`/`Write` streams.
///
/// # Errors
///
/// Returns an `io::Error` if reading from `reader` or writing to `writer` fails,
/// or if the peer sends malformed plugin protocol stanzas.
pub fn run_identity_v1<R: Read, W: Write>(
    reader: R,
    writer: W,
    mut plugin: impl IdentityPluginV1,
) -> io::Result<()> {
    let mut conn = IoConnection::new(reader, writer);

    let (identities, stanzas) = receive_identity_phase1(&mut conn)?;

    let identities = identities.and_then(|items| {
        let errors: Vec<_> = items
            .into_iter()
            .enumerate()
            .filter_map(|(index, item)| {
                bech32_decode(
                    &item,
                    |_| "invalid Bech32 encoding",
                    |hrp| {
                        parse_identity_hrp(hrp.as_str())
                            .map(|_| ())
                            .ok_or("invalid HRP")
                    },
                    |hrp, bytes| Ok((hrp, SecretSlice::from(bytes.collect::<Vec<_>>()))),
                )
                .map_err(|message| identity::Error::Identity {
                    index,
                    message: message.to_owned(),
                })
                .and_then(|(hrp, bytes)| {
                    let name = parse_identity_hrp(hrp.as_str()).unwrap_or_default();
                    plugin.add_identity(index, &name, bytes.expose_secret())
                })
                .err()
            })
            .collect();

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    });

    let stanzas = stanzas.and_then(|recipient_stanzas| {
        let mut grouped: Vec<Vec<Stanza>> = Vec::new();
        let mut errors = Vec::new();
        for (file_index, stanza) in recipient_stanzas {
            if let Some(file) = grouped.get_mut(file_index) {
                file.push(stanza);
            } else if grouped.len() == file_index {
                grouped.push(vec![stanza]);
            } else {
                errors.push(identity::Error::Internal {
                    message: format!(
                        "{RECIPIENT_STANZA} file indices are not ordered and monotonically increasing"
                    ),
                });
            }
        }
        if errors.is_empty() {
            Ok(grouped)
        } else {
            Err(errors)
        }
    });

    let result = (|| -> io::Result<()> {
        let stanzas = match (identities, stanzas) {
            (Ok(()), Ok(stanzas)) => stanzas,
            (Err(e1), Err(e2)) => {
                for error in e1.into_iter().chain(e2) {
                    send_identity_error(&mut conn, &error)?;
                }
                return Ok(());
            }
            (Err(errors), _) | (_, Err(errors)) => {
                for error in errors {
                    send_identity_error(&mut conn, &error)?;
                }
                return Ok(());
            }
        };

        let unwrapped = plugin.unwrap_file_keys(stanzas, IoIdentityCallbacks(&mut conn))?;
        for (file_index, file_key) in unwrapped {
            match file_key {
                Ok(file_key) => {
                    let idx_str = file_index.to_string();
                    conn.bidir_command("file-key", &[&idx_str], file_key.expose_secret())?
                        .map_err(|e| io::Error::other(format!("unexpected error: {e}")))?;
                }
                Err(errors) => {
                    for error in errors {
                        send_identity_error(&mut conn, &error)?;
                    }
                }
            }
        }

        Ok(())
    })();

    result?;
    conn.done()
}

fn parse_identity_hrp(hrp: &str) -> Option<String> {
    if hrp.len() > PLUGIN_IDENTITY_PREFIX.len()
        && hrp.starts_with(PLUGIN_IDENTITY_PREFIX)
        && hrp.ends_with('-')
    {
        Some(
            hrp.split_at(PLUGIN_IDENTITY_PREFIX.len())
                .1
                .trim_end_matches('-')
                .to_lowercase(),
        )
    } else {
        None
    }
}

fn parse_bech32_items<E>(
    items: Result<Vec<String>, Vec<E>>,
    plugin_name: impl Fn(&str) -> Option<String>,
    error: impl Fn(usize) -> E,
    mut adder: impl FnMut(usize, &str, Vec<u8>) -> Result<(), E>,
) -> Result<usize, Vec<E>> {
    items.and_then(|items| {
        let count = items.len();
        let errors: Vec<_> = items
            .into_iter()
            .enumerate()
            .filter_map(|(index, item)| {
                bech32_decode(
                    &item,
                    |_| (),
                    |_| Ok(()),
                    |hrp, bytes| {
                        plugin_name(hrp.as_str())
                            .map(|name| (name, bytes.collect::<Vec<u8>>()))
                            .ok_or(())
                    },
                )
                .map_err(|()| error(index))
                .and_then(|(name, bytes)| adder(index, &name, bytes))
                .err()
            })
            .collect();

        if errors.is_empty() {
            Ok(count)
        } else {
            Err(errors)
        }
    })
}

fn validate_labels(
    labels_supported: Result<bool, Vec<recipient::Error>>,
    required_labels: HashSet<String>,
) -> Result<HashSet<String>, Vec<recipient::Error>> {
    match (labels_supported, required_labels.is_empty()) {
        (Ok(true), _) | (Ok(false), true) => {
            if required_labels.contains("") {
                Err(vec![recipient::Error::Internal {
                    message: "Plugin tried to use the empty string as a label".into(),
                }])
            } else if required_labels.iter().all(is_arbitrary_string) {
                Ok(required_labels)
            } else {
                Err(vec![recipient::Error::Internal {
                    message: "Plugin tried to use a label containing an invalid character".into(),
                }])
            }
        }
        (Ok(false), false) => Err(vec![recipient::Error::Internal {
            message: "Plugin requires labels but client does not support them".into(),
        }]),
        (Err(errors), true) => Err(errors),
        (Err(mut errors), false) => {
            errors.push(recipient::Error::Internal {
                message: "Plugin requires labels but client does not support them".into(),
            });
            Err(errors)
        }
    }
}

type RecipientPhase1Result = (
    Result<Vec<String>, Vec<recipient::Error>>,
    Result<Vec<String>, Vec<recipient::Error>>,
    Result<Vec<FileKey>, Vec<recipient::Error>>,
    Result<bool, Vec<recipient::Error>>,
);

fn receive_recipient_phase1<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
) -> io::Result<RecipientPhase1Result> {
    let mut recipients: Result<Vec<String>, Vec<recipient::Error>> = Ok(Vec::new());
    let mut identities: Result<Vec<String>, Vec<recipient::Error>> = Ok(Vec::new());
    let mut file_keys: Result<Vec<FileKey>, Vec<recipient::Error>> = Ok(Vec::new());
    let mut labels_count: usize = 0;

    loop {
        let stanza = conn.receive()?;
        if stanza.tag == COMMAND_DONE {
            break;
        }
        match stanza.tag.as_str() {
            ADD_RECIPIENT => {
                let res = match (&stanza.args[..], &stanza.body[..]) {
                    ([recipient], []) => Ok(recipient.clone()),
                    _ => Err(recipient::Error::Internal {
                        message: format!(
                            "{ADD_RECIPIENT} command must have exactly one metadata argument and no data"
                        ),
                    }),
                };
                push_validated(res, &mut recipients);
            }
            ADD_IDENTITY => {
                let res = match (&stanza.args[..], &stanza.body[..]) {
                    ([identity], []) => Ok(identity.clone()),
                    _ => Err(recipient::Error::Internal {
                        message: format!(
                            "{ADD_IDENTITY} command must have exactly one metadata argument and no data"
                        ),
                    }),
                };
                push_validated(res, &mut identities);
            }
            WRAP_FILE_KEY => {
                let body = Zeroizing::new(stanza.body);
                let res = FileKey::try_init_with_mut(|file_key| {
                    if body.len() == file_key.len() {
                        file_key.copy_from_slice(&body);
                        Ok(())
                    } else {
                        Err(recipient::Error::Internal {
                            message: "invalid file key length".to_owned(),
                        })
                    }
                });
                push_validated(res, &mut file_keys);
            }
            EXTENSION_LABELS => {
                labels_count += 1;
            }
            _ => {}
        }
    }

    let (recipients, identities) = match (recipients, identities) {
        (Ok(r), Ok(i)) if r.is_empty() && i.is_empty() => (
            Err(vec![recipient::Error::Internal {
                message: format!("Need at least one {ADD_RECIPIENT} or {ADD_IDENTITY} command"),
            }]),
            Err(Vec::new()),
        ),
        other => other,
    };

    let file_keys = match file_keys {
        Ok(f) if f.is_empty() => Err(vec![recipient::Error::Internal {
            message: format!("Need at least one {WRAP_FILE_KEY} command"),
        }]),
        other => other,
    };

    let labels_supported = match labels_count {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(vec![recipient::Error::Internal {
            message: format!("Received more than one {EXTENSION_LABELS} command"),
        }]),
    };

    Ok((recipients, identities, file_keys, labels_supported))
}

type IdentityPhase1Result = (
    Result<Vec<String>, Vec<identity::Error>>,
    Result<Vec<(usize, Stanza)>, Vec<identity::Error>>,
);

fn receive_identity_phase1<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
) -> io::Result<IdentityPhase1Result> {
    let mut identities: Result<Vec<String>, Vec<identity::Error>> = Ok(Vec::new());
    let mut stanzas: Result<Vec<(usize, Stanza)>, Vec<identity::Error>> = Ok(Vec::new());

    loop {
        let mut stanza = conn.receive()?;
        if stanza.tag == COMMAND_DONE {
            break;
        }
        match stanza.tag.as_str() {
            ADD_IDENTITY => {
                let res = match (&stanza.args[..], &stanza.body[..]) {
                    ([identity], []) => Ok(identity.clone()),
                    _ => Err(identity::Error::Internal {
                        message: format!(
                            "{ADD_IDENTITY} command must have exactly one metadata argument and no data"
                        ),
                    }),
                };
                push_validated(res, &mut identities);
            }
            RECIPIENT_STANZA => {
                let res = if stanza.args.len() >= 2 {
                    let file_index = stanza.args.remove(0);
                    stanza.tag = stanza.args.remove(0);
                    file_index
                        .parse::<usize>()
                        .map(|i| (i, stanza))
                        .map_err(|_| identity::Error::Internal {
                            message: format!(
                                "first metadata argument to {RECIPIENT_STANZA} must be an integer"
                            ),
                        })
                } else {
                    Err(identity::Error::Internal {
                        message: format!(
                            "{RECIPIENT_STANZA} command must have at least two metadata arguments"
                        ),
                    })
                };
                push_validated(res, &mut stanzas);
            }
            _ => {}
        }
    }

    Ok((identities, stanzas))
}

fn push_validated<T, E>(val: Result<T, E>, target: &mut Result<Vec<T>, Vec<E>>) {
    match val {
        Ok(item) => {
            if let Ok(items) = target {
                items.push(item);
            }
        }
        Err(err) => match target {
            Ok(_) => *target = Err(vec![err]),
            Err(errors) => errors.push(err),
        },
    }
}

struct IoConnection<R: Read, W: Write> {
    input: BufReader<R>,
    output: W,
}

impl<R: Read, W: Write> IoConnection<R, W> {
    fn new(reader: R, writer: W) -> Self {
        Self {
            input: BufReader::new(reader),
            output: writer,
        }
    }

    fn send(&mut self, command: &str, metadata: &[&str], data: &[u8]) -> io::Result<()> {
        write!(self.output, "-> {command}")?;
        for arg in metadata {
            write!(self.output, " {arg}")?;
        }
        writeln!(self.output)?;

        let mut encoded = Zeroizing::new([0u8; STANZA_BODY_COLUMNS_PER_LINE]);
        let (chunks, remainder) = data.as_chunks::<STANZA_BODY_BYTES_PER_LINE>();
        for chunk in chunks {
            let line = STANDARD_NO_PAD
                .encode_slice(chunk, &mut *encoded)
                .map_err(|err| io::Error::other(format!("base64 encode error: {err}")))?;
            self.output.write_all(&encoded[..line])?;
            self.output.write_all(b"\n")?;
        }
        let rem_len = STANDARD_NO_PAD
            .encode_slice(remainder, &mut *encoded)
            .map_err(|err| io::Error::other(format!("base64 encode error: {err}")))?;
        self.output.write_all(&encoded[..rem_len])?;
        self.output.write_all(b"\n")?;
        self.output.flush()
    }

    fn send_stanza(&mut self, command: &str, metadata: &[&str], stanza: &Stanza) -> io::Result<()> {
        let mut full_meta = Vec::with_capacity(metadata.len() + 1 + stanza.args.len());
        full_meta.extend_from_slice(metadata);
        full_meta.push(stanza.tag.as_str());
        for arg in &stanza.args {
            full_meta.push(arg.as_str());
        }
        self.send(command, &full_meta, &stanza.body)
    }

    fn receive(&mut self) -> io::Result<Stanza> {
        let mut header = Zeroizing::new(String::new());
        if self.input.read_line(&mut header)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading stanza header",
            ));
        }

        let trimmed = header.strip_suffix('\n').ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated stanza header")
        })?;
        let rest = trimmed
            .strip_prefix("-> ")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid stanza prefix"))?;

        let mut parts = rest.split(' ');
        let tag = parts
            .next()
            .filter(is_arbitrary_string)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid stanza tag"))?
            .to_owned();
        let mut args = Vec::new();
        for part in parts {
            if !is_arbitrary_string(&part) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid stanza argument",
                ));
            }
            args.push(part.to_owned());
        }

        let mut body = Vec::new();
        let mut line = Zeroizing::new(String::new());
        loop {
            line.clear();
            if self.input.read_line(&mut line)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF while reading stanza body",
                ));
            }
            let b64 = line.strip_suffix('\n').ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated stanza body line")
            })?;
            if b64.len() > STANZA_BODY_COLUMNS_PER_LINE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stanza body line exceeds 64 columns",
                ));
            }
            if b64.len() == STANZA_BODY_COLUMNS_PER_LINE {
                let decoded = STANDARD_NO_PAD.decode(b64).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid stanza base64")
                })?;
                body.extend_from_slice(&decoded);
            } else {
                if !b64.is_empty() {
                    let decoded = STANDARD_NO_PAD.decode(b64).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid stanza base64")
                    })?;
                    body.extend_from_slice(&decoded);
                }
                break;
            }
        }

        Ok(Stanza { tag, args, body })
    }

    fn bidir_command(
        &mut self,
        command: &str,
        metadata: &[&str],
        data: &[u8],
    ) -> age_core::plugin::Result<Stanza> {
        self.send(command, metadata, data)?;
        self.receive_response()
    }

    fn bidir_stanza(
        &mut self,
        command: &str,
        metadata: &[&str],
        stanza: &Stanza,
    ) -> age_core::plugin::Result<Stanza> {
        self.send_stanza(command, metadata, stanza)?;
        self.receive_response()
    }

    fn receive_response(&mut self) -> age_core::plugin::Result<Stanza> {
        let s = self.receive()?;
        match s.tag.as_str() {
            RESPONSE_OK => Ok(Ok(s)),
            RESPONSE_FAIL => Ok(Err(age_core::plugin::Error::Fail)),
            RESPONSE_UNSUPPORTED => Ok(Err(age_core::plugin::Error::Unsupported)),
            tag => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected response: {tag}"),
            )),
        }
    }

    fn done(&mut self) -> io::Result<()> {
        self.send(COMMAND_DONE, &[], &[])
    }
}

fn send_recipient_error<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
    error: &recipient::Error,
) -> io::Result<()> {
    let (kind, index, message) = match error {
        recipient::Error::Recipient { index, message } => {
            ("recipient", Some(index.to_string()), message.as_str())
        }
        recipient::Error::Identity { index, message } => {
            ("identity", Some(index.to_string()), message.as_str())
        }
        recipient::Error::Internal { message } => ("internal", None, message.as_str()),
    };
    let metadata: Vec<&str> = match &index {
        Some(idx) => vec![kind, idx.as_str()],
        None => vec![kind],
    };
    conn.bidir_command("error", &metadata, message.as_bytes())?
        .map_err(|e| io::Error::other(format!("unexpected error response: {e}")))?;
    Ok(())
}

fn send_identity_error<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
    error: &identity::Error,
) -> io::Result<()> {
    let (kind, first, second, message) = match error {
        identity::Error::Identity { index, message } => {
            ("identity", Some(index.to_string()), None, message.as_str())
        }
        identity::Error::Internal { message } => ("internal", None, None, message.as_str()),
        identity::Error::Stanza {
            file_index,
            stanza_index,
            message,
        } => (
            "stanza",
            Some(file_index.to_string()),
            Some(stanza_index.to_string()),
            message.as_str(),
        ),
    };
    let metadata: Vec<&str> = match (&first, &second) {
        (Some(a), Some(b)) => vec![kind, a.as_str(), b.as_str()],
        (Some(a), None) => vec![kind, a.as_str()],
        _ => vec![kind],
    };
    conn.bidir_command("error", &metadata, message.as_bytes())?
        .map_err(|e| io::Error::other(format!("unexpected error response: {e}")))?;
    Ok(())
}

struct IoRecipientCallbacks<'a, R: Read, W: Write>(&'a mut IoConnection<R, W>);

impl<R: Read, W: Write> Callbacks<recipient::Error> for IoRecipientCallbacks<'_, R, W> {
    fn message(&mut self, message: &str) -> age_core::plugin::Result<()> {
        self.0
            .bidir_command("msg", &[], message.as_bytes())
            .map(|res| res.map(|_| ()))
    }

    fn confirm(
        &mut self,
        message: &str,
        yes_string: &str,
        no_string: Option<&str>,
    ) -> age_core::plugin::Result<bool> {
        send_confirm(self.0, message, yes_string, no_string)
    }

    fn request_public(&mut self, message: &str) -> age_core::plugin::Result<String> {
        send_request_public(self.0, message)
    }

    fn request_secret(&mut self, message: &str) -> age_core::plugin::Result<SecretString> {
        send_request_secret(self.0, message)
    }

    fn error(&mut self, error: recipient::Error) -> age_core::plugin::Result<()> {
        send_recipient_error(self.0, &error)?;
        Ok(Ok(()))
    }
}

struct IoIdentityCallbacks<'a, R: Read, W: Write>(&'a mut IoConnection<R, W>);

impl<R: Read, W: Write> Callbacks<identity::Error> for IoIdentityCallbacks<'_, R, W> {
    fn message(&mut self, message: &str) -> age_core::plugin::Result<()> {
        self.0
            .bidir_command("msg", &[], message.as_bytes())
            .map(|res| res.map(|_| ()))
    }

    fn confirm(
        &mut self,
        message: &str,
        yes_string: &str,
        no_string: Option<&str>,
    ) -> age_core::plugin::Result<bool> {
        send_confirm(self.0, message, yes_string, no_string)
    }

    fn request_public(&mut self, message: &str) -> age_core::plugin::Result<String> {
        send_request_public(self.0, message)
    }

    fn request_secret(&mut self, message: &str) -> age_core::plugin::Result<SecretString> {
        send_request_secret(self.0, message)
    }

    fn error(&mut self, error: identity::Error) -> age_core::plugin::Result<()> {
        send_identity_error(self.0, &error)?;
        Ok(Ok(()))
    }
}

fn send_confirm<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
    message: &str,
    yes_string: &str,
    no_string: Option<&str>,
) -> age_core::plugin::Result<bool> {
    let encoded: Vec<String> = Some(yes_string)
        .into_iter()
        .chain(no_string)
        .map(|s| STANDARD_NO_PAD.encode(s))
        .collect();
    let metadata: Vec<&str> = encoded.iter().map(String::as_str).collect();
    conn.bidir_command("confirm", &metadata, message.as_bytes())
        .and_then(|res| match res {
            Ok(s) => match &s.args[..] {
                [x] if x == "yes" => Ok(Ok(true)),
                [x] if x == "no" => Ok(Ok(false)),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid response to confirm command",
                )),
            },
            Err(e) => Ok(Err(e)),
        })
}

fn send_request_public<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
    message: &str,
) -> age_core::plugin::Result<String> {
    conn.bidir_command("request-public", &[], message.as_bytes())
        .and_then(|res| match res {
            Ok(s) => String::from_utf8(s.body)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response is not UTF-8"))
                .map(Ok),
            Err(e) => Ok(Err(e)),
        })
}

fn send_request_secret<R: Read, W: Write>(
    conn: &mut IoConnection<R, W>,
    message: &str,
) -> age_core::plugin::Result<SecretString> {
    conn.bidir_command("request-secret", &[], message.as_bytes())
        .and_then(|res| match res {
            Ok(s) => String::from_utf8(s.body)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "secret is not UTF-8"))
                .map(|s| Ok(SecretString::from(s))),
            Err(e) => Ok(Err(e)),
        })
}
