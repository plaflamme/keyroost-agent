use std::{
    collections::HashSet,
    io::{self, Read, Write},
    sync::Arc,
};

use age_core::{
    format::{FileKey, Stanza, is_arbitrary_string},
    primitives::bech32_decode,
    secrecy::{ExposeSecret, SecretSlice, SecretString, zeroize::Zeroizing},
};
use age_plugin::{
    Callbacks,
    recipient::{self, RecipientPluginV1},
};
use smith_core::card::CardOperationOutcome;
use subtle::ConstantTimeEq;

use crate::{
    backend::{AgePivBackend, parse_piv_p256_certificate},
    p256tag::Recipient,
    stub::{PLUGIN_NAME, Stub, StubBinding},
};

use super::{
    ADD_IDENTITY, COMMAND_DONE, IoConnection, RECIPIENT_STANZA, parse_identity_hrp, push_validated,
    send_confirm, send_request_public, send_request_secret,
};

const PLUGIN_RECIPIENT_PREFIX: &str = "age1";
const ADD_RECIPIENT: &str = "add-recipient";
const WRAP_FILE_KEY: &str = "wrap-file-key";
const EXTENSION_LABELS: &str = "extension-labels";
const LABELS: &str = "labels";

/// `age-plugin` `recipient-v1` implementation backed by [`AgePivBackend`].
pub(crate) struct AgeRecipientPlugin {
    backend: Arc<dyn AgePivBackend>,
    rt: tokio::runtime::Handle,
    recipients: Vec<Recipient>,
}

impl AgeRecipientPlugin {
    /// Construct a new recipient plugin handler using `backend` and `rt` for async PIV calls.
    #[must_use]
    pub(crate) fn new(backend: Arc<dyn AgePivBackend>, rt: tokio::runtime::Handle) -> Self {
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

/// Run the C2SP `age-plugin` `recipient-v1` state machine over arbitrary `Read`/`Write` streams.
///
/// # Errors
///
/// Returns an `io::Error` if reading from `reader` or writing to `writer` fails,
/// or if the peer sends malformed plugin protocol stanzas.
pub(crate) fn run_recipient_v1<R: Read, W: Write>(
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
