//! Pure-Rust multi-protocol agent library (SSH, GPG, etc.) backed by smart-card
//! PIV and `OpenPGP` applets via `keyroost` APIs.
//!
//! Use [`run_protocols`] to bind Unix-domain sockets for the requested protocols
//! concurrently, or [`run_with_listeners`] to serve pre-bound listeners (for example from
//! systemd socket activation). Active protocols share the same smart-card sessions,
//! PIN cache, pinentry integration, and idle timer.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::task::JoinSet;
use tracing::debug;

pub use keyroost_piv::Slot as PivSlot;
use smith_age::AgeAgent;
pub use smith_core::card::Serial;
use smith_core::{
    AgentContext, ProtocolAgent,
    card::{self, OpenPgpCard, PivCard},
    idle::{AbortOnDrop, IdleTracker, run_idle_disconnect_loop, run_with_idle_exit},
    pin_cache, pinentry,
};
pub use smith_core::{ConnectionMode, PinCacheStrategy};
use smith_gpg::{GPG_OPENPGP_SLOTS, GpgAgent};
use smith_ssh::{
    SshAgent,
    backend::{CachedSshBackend, SshBackend},
    openpgp as ssh_openpgp, piv as ssh_piv,
};

/// Default GPG agent version reported for `GETINFO version` and `SCD GETINFO version`.
pub const DEFAULT_GPG_VERSION: &str = smith_gpg::DEFAULT_AGENT_VERSION;

/// Smart-card applets supported by a [`Protocol`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppletSupport {
    /// Whether the protocol can use the PIV applet.
    pub piv: bool,
    /// Whether the protocol can use the `OpenPGP` applet.
    pub openpgp: bool,
}

impl AppletSupport {
    /// Returns `true` if this protocol can only operate with the PIV applet.
    #[must_use]
    pub const fn requires_piv(self) -> bool {
        self.piv && !self.openpgp
    }

    /// Returns `true` if this protocol can only operate with the `OpenPGP` applet.
    #[must_use]
    pub const fn requires_openpgp(self) -> bool {
        self.openpgp && !self.piv
    }
}

/// Supported agent protocols served by `smith-agent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    /// SSH agent (`ssh-agent`) protocol.
    Ssh,
    /// GPG agent (Assuan) protocol.
    Gpg,
    /// Age (`age-plugin-smith-agent`) protocol.
    Age,
}

impl Protocol {
    /// All supported protocols in canonical order.
    pub const ALL: &[Self] = &[Self::Ssh, Self::Gpg, Self::Age];

    /// Canonical lowercase name of this protocol (used for systemd `LISTEN_FDNAMES` and diagnostics).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Gpg => "gpg",
            Self::Age => "age",
        }
    }

    /// Parse a protocol name (case-insensitive).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|proto| proto.name().eq_ignore_ascii_case(name))
    }

    /// Smart-card applets supported by this protocol.
    #[must_use]
    pub const fn supported_applets(self) -> AppletSupport {
        match self {
            Self::Ssh => AppletSupport {
                piv: true,
                openpgp: true,
            },
            Self::Gpg => AppletSupport {
                piv: false,
                openpgp: true,
            },
            Self::Age => AppletSupport {
                piv: true,
                openpgp: false,
            },
        }
    }

    fn validate_options(self, options: &AgentOptions) -> Result<(), std::io::Error> {
        let support = self.supported_applets();
        if support.requires_piv() && options.piv.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} protocol requires PIV options", self.name()),
            ));
        }
        if support.requires_openpgp() && options.openpgp.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} protocol requires OpenPGP options", self.name()),
            ));
        }
        Ok(())
    }

    fn build(
        self,
        ctx: &AgentContext,
        socket_name: Option<String>,
    ) -> Result<Arc<dyn ProtocolAgent>, std::io::Error> {
        match self {
            Self::Ssh => {
                let mut backends: Vec<Arc<dyn SshBackend>> = Vec::new();
                if let Some(piv) = ctx.piv.clone() {
                    backends.push(Arc::new(CachedSshBackend::new(piv)));
                }
                if let Some(openpgp) = ctx.openpgp.clone() {
                    backends.push(Arc::new(CachedSshBackend::new(openpgp)));
                }
                Ok(Arc::new(SshAgent::new(
                    backends,
                    ctx.idle_tracker.clone(),
                    Arc::clone(&ctx.pin_provider),
                )))
            }
            Self::Gpg => {
                let Some(openpgp) = ctx.openpgp.clone() else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "gpg protocol requires OpenPGP options",
                    ));
                };
                Ok(Arc::new(GpgAgent::new(
                    openpgp,
                    ctx.idle_tracker.clone(),
                    Arc::clone(&ctx.pin_provider),
                    socket_name,
                    ctx.gpg_version.clone(),
                )))
            }
            Self::Age => {
                let Some(piv) = ctx.piv.clone() else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "age protocol requires PIV options",
                    ));
                };
                Ok(Arc::new(AgeAgent::from_piv(piv, ctx.idle_tracker.clone())))
            }
        }
    }
}

/// Unix-domain socket paths to bind for each requested [`Protocol`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtocolSockets(BTreeMap<Protocol, PathBuf>);

impl ProtocolSockets {
    /// Create an empty set of protocol sockets.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder-style insertion of a socket path for `protocol`.
    #[must_use]
    pub fn with(mut self, protocol: Protocol, path: impl Into<PathBuf>) -> Self {
        self.0.insert(protocol, path.into());
        self
    }

    /// Insert a socket path for `protocol`.
    pub fn insert(&mut self, protocol: Protocol, path: impl Into<PathBuf>) -> Option<PathBuf> {
        self.0.insert(protocol, path.into())
    }

    /// Returns `true` if no protocol sockets are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the set of enabled protocols.
    #[must_use]
    pub fn protocols(&self) -> BTreeSet<Protocol> {
        self.0.keys().copied().collect()
    }
}

/// A pre-bound Unix-domain socket listener with optional socket path metadata.
#[derive(Debug)]
pub struct ProtocolListener {
    /// Pre-bound Unix-domain socket listener.
    pub listener: UnixListener,
    /// Optional socket path reported by protocols that need it (for example GPG `GETINFO socket_name`).
    pub socket_name: Option<String>,
}

impl ProtocolListener {
    /// Wrap a pre-bound [`UnixListener`] with no explicit socket name.
    #[must_use]
    pub const fn new(listener: UnixListener) -> Self {
        Self {
            listener,
            socket_name: None,
        }
    }

    /// Attach an explicit socket name to this listener.
    #[must_use]
    pub fn with_socket_name(mut self, name: impl Into<String>) -> Self {
        self.socket_name = Some(name.into());
        self
    }

    fn resolved_socket_name(&self) -> Option<String> {
        self.socket_name.clone().or_else(|| {
            self.listener
                .local_addr()
                .ok()
                .and_then(|addr| addr.as_pathname().map(|p| p.to_string_lossy().into_owned()))
        })
    }
}

impl From<UnixListener> for ProtocolListener {
    fn from(listener: UnixListener) -> Self {
        Self::new(listener)
    }
}

/// Pre-bound Unix-domain socket listeners for each requested [`Protocol`].
#[derive(Debug, Default)]
pub struct ProtocolListeners(BTreeMap<Protocol, ProtocolListener>);

impl ProtocolListeners {
    /// Create an empty set of protocol listeners.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder-style insertion of a listener for `protocol`.
    #[must_use]
    pub fn with(mut self, protocol: Protocol, listener: impl Into<ProtocolListener>) -> Self {
        self.0.insert(protocol, listener.into());
        self
    }

    /// Insert a listener for `protocol`.
    pub fn insert(
        &mut self,
        protocol: Protocol,
        listener: impl Into<ProtocolListener>,
    ) -> Option<ProtocolListener> {
        self.0.insert(protocol, listener.into())
    }

    /// Returns `true` if no protocol listeners are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the set of enabled protocols.
    #[must_use]
    pub fn protocols(&self) -> BTreeSet<Protocol> {
        self.0.keys().copied().collect()
    }
}

/// Configuration options for the PIV smart-card applet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PivOptions {
    /// Optional case-insensitive PC/SC reader name substring filter.
    ///
    /// When `None`, all connected PC/SC readers with a PIV applet are discovered.
    pub reader_filter: Option<String>,
    /// Optional card serial number to pin this backend to.
    ///
    /// When `Some(serial)`, only the PIV card reporting `serial` is exposed or used.
    pub serial: Option<Serial>,
    /// Optional explicit list of PIV slots to expose.
    ///
    /// When `None`, the default slot set (`Authentication`, `CardAuthentication`,
    /// `Signature`, and all retired slots `82`–`95`) is used. Duplicate entries
    /// are deduplicated while preserving order.
    pub slots: Option<Vec<PivSlot>>,
}

impl PivOptions {
    fn card_filter(&self) -> card::CardFilter {
        card::CardFilter::new(self.reader_filter.clone(), self.serial)
    }

    /// Create PIV options filtering readers by `reader_filter` using the default slot set.
    #[must_use]
    pub fn new(reader_filter: impl Into<String>) -> Self {
        Self {
            reader_filter: Some(reader_filter.into()),
            serial: None,
            slots: None,
        }
    }

    /// Set the optional case-insensitive PC/SC reader name substring filter.
    #[must_use]
    pub fn with_reader_filter(mut self, reader_filter: Option<String>) -> Self {
        self.reader_filter = reader_filter;
        self
    }

    /// Pin this backend to a specific PIV card serial number.
    #[must_use]
    pub const fn with_serial(mut self, serial: Serial) -> Self {
        self.serial = Some(serial);
        self
    }

    /// Restrict the exposed PIV slots to `slots`.
    #[must_use]
    pub fn with_slots(mut self, slots: Vec<PivSlot>) -> Self {
        self.slots = Some(slots);
        self
    }
}

/// Configuration options for the `OpenPGP` smart-card applet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenPgpOptions {
    /// Optional case-insensitive PC/SC reader name substring filter.
    ///
    /// When `None`, all connected PC/SC readers with an `OpenPGP` applet are discovered.
    pub reader_filter: Option<String>,
    /// Optional card serial number to pin this backend to.
    ///
    /// When `Some(serial)`, only the `OpenPGP` card reporting `serial` is exposed or used.
    pub serial: Option<Serial>,
}

impl OpenPgpOptions {
    fn card_filter(&self) -> card::CardFilter {
        card::CardFilter::new(self.reader_filter.clone(), self.serial)
    }

    /// Create `OpenPGP` options filtering readers by `reader_filter`.
    #[must_use]
    pub fn new(reader_filter: impl Into<String>) -> Self {
        Self {
            reader_filter: Some(reader_filter.into()),
            serial: None,
        }
    }

    /// Set the optional case-insensitive PC/SC reader name substring filter.
    #[must_use]
    pub fn with_reader_filter(mut self, reader_filter: Option<String>) -> Self {
        self.reader_filter = reader_filter;
        self
    }

    /// Pin this backend to a specific `OpenPGP` card serial number.
    #[must_use]
    pub const fn with_serial(mut self, serial: Serial) -> Self {
        self.serial = Some(serial);
        self
    }
}

/// Parse a smart-card serial number into a [`Serial`].
///
/// Accepts plain decimal integers (for example `12345678`) or `0x`/`0X`-prefixed
/// hexadecimal integers (for example `0x37806840` or 16-byte Nitrokey serials).
///
/// Note that on `YubiKey` hardware, `keyroost-transport` reports PIV serials as
/// decimal integers (e.g. `37806840`) while `OpenPGP` AID serials are raw BCD
/// hexadecimal (e.g. `0x37806840`).
///
/// # Errors
///
/// Returns an error message if `s` is empty, zero, contains invalid characters,
/// or overflows `u128`.
pub fn parse_serial(s: &str) -> Result<Serial, String> {
    s.parse()
}

/// Parse a PIV slot identifier or name into a [`PivSlot`].
///
/// Accepts case-insensitive hex key references (`9a`, `9c`, `9d`, `9e`, `82`–`95`,
/// with optional `0x` prefix), standard names (`authentication`/`auth`,
/// `signature`/`sig`, `key-management`/`keymgmt`/`km`,
/// `card-authentication`/`card-auth`), and retired slot names
/// (`retired1`–`retired20`, `retired-1`–`retired-20`, `r1`–`r20`).
///
/// # Errors
///
/// Returns an error message if `s` is not a recognized PIV slot identifier.
pub fn parse_piv_slot(s: &str) -> Result<PivSlot, String> {
    card::parse_piv_slot(s)
}

/// Configuration options for running `smith-agent` (SSH, GPG, or both protocols).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentOptions {
    /// Optional PIV smart-card applet configuration (used by the SSH protocol).
    pub piv: Option<PivOptions>,
    /// Optional `OpenPGP` smart-card applet configuration (used by SSH and/or GPG protocols).
    pub openpgp: Option<OpenPgpOptions>,
    /// Optional path or name of the `pinentry` binary to invoke for PIN prompts.
    pub pinentry_binary: Option<String>,
    /// Strategy for managing PC/SC connections to the smart-card applets.
    pub connection_mode: ConnectionMode,
    /// Optional idle timeout for disconnecting persistent sessions.
    pub idle_timeout: Option<Duration>,
    /// Whether the agent should exit once the idle timeout elapses (e.g. for socket activation).
    pub exit_on_idle: bool,
    /// Strategy for caching smart-card PINs.
    pub pin_cache: PinCacheStrategy,
    /// Optional GPG agent version reported for `GETINFO version` and `SCD GETINFO version`.
    ///
    /// When `None`, defaults to [`DEFAULT_GPG_VERSION`].
    pub gpg_version: Option<String>,
}

/// Parse and validate a GPG version string (for example `2.4.9` or `2.5.1-beta1`).
///
/// `GnuPG` parses the leading `major.minor.micro` components when comparing agent and
/// client versions, optionally followed by a non-whitespace suffix.
///
/// # Errors
///
/// Returns an error message if `s` is empty, does not start with `major.minor.micro`
/// unsigned integers, or contains whitespace or ASCII control characters.
pub fn parse_gpg_version(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("GPG version cannot be empty".to_owned());
    }
    if s.bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!(
            "invalid GPG version '{s}': must not contain whitespace or control characters"
        ));
    }

    let mut parts = s.splitn(3, '.');
    let (Some(major), Some(minor), Some(micro_and_rest)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return Err(format!(
            "invalid GPG version '{s}': expected major.minor.micro (for example 2.4.9)"
        ));
    };

    if major.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || major.parse::<u32>().is_err()
        || minor.is_empty()
        || !minor.bytes().all(|b| b.is_ascii_digit())
        || minor.parse::<u32>().is_err()
    {
        return Err(format!(
            "invalid GPG version '{s}': expected major.minor.micro (for example 2.4.9)"
        ));
    }

    let micro_end = micro_and_rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(micro_and_rest.len());
    let micro = &micro_and_rest[..micro_end];
    if micro.is_empty() || micro.parse::<u32>().is_err() {
        return Err(format!(
            "invalid GPG version '{s}': expected major.minor.micro (for example 2.4.9)"
        ));
    }

    Ok(s.to_owned())
}

/// Parse a human-friendly duration string into a [`Duration`].
///
/// Supports `0`, bare seconds (e.g. `300`), and combinations of `h`, `m`, and `s`
/// suffixes (e.g. `30s`, `10m`, `1h`, `1h30m`).
///
/// # Errors
///
/// Returns an error message if `s` is empty, negative, contains unknown units,
/// or overflows `u64` seconds.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("duration cannot be empty".to_owned());
    }

    if s.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = s
            .parse()
            .map_err(|_| format!("invalid duration '{s}': value too large"))?;
        return Ok(Duration::from_secs(secs));
    }

    let mut total_secs: u64 = 0;
    let mut rest = s;
    while !rest.is_empty() {
        let digit_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digit_end == 0 {
            return Err(format!("invalid duration '{s}'"));
        }
        let value: u64 = rest[..digit_end]
            .parse()
            .map_err(|_| format!("invalid duration '{s}': value too large"))?;
        rest = &rest[digit_end..];
        let mut chars = rest.chars();
        let Some(unit) = chars.next() else {
            return Err(format!("invalid duration '{s}': missing unit suffix"));
        };
        let multiplier: u64 = match unit {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            _ => return Err(format!("invalid duration '{s}': unsupported unit '{unit}'")),
        };
        let part = value
            .checked_mul(multiplier)
            .ok_or_else(|| format!("invalid duration '{s}': value too large"))?;
        total_secs = total_secs
            .checked_add(part)
            .ok_or_else(|| format!("invalid duration '{s}': value too large"))?;
        rest = chars.as_str();
    }

    Ok(Duration::from_secs(total_secs))
}

/// Check whether any PIV applet matching `options` (including optional `serial`) is present.
///
/// # Errors
///
/// Returns an error if communicating with PC/SC fails.
pub fn probe_piv_card(options: &PivOptions) -> Result<bool, std::io::Error> {
    PivCard::probe_card_matching(&options.card_filter())
        .map_err(|err| std::io::Error::other(err.to_string()))
}

/// Check whether any `OpenPGP` applet matching `options` (including optional `serial`) is present.
///
/// # Errors
///
/// Returns an error if communicating with PC/SC fails.
pub fn probe_openpgp_card(options: &OpenPgpOptions) -> Result<bool, std::io::Error> {
    OpenPgpCard::probe_card_matching(&options.card_filter())
        .map_err(|err| std::io::Error::other(err.to_string()))
}

/// Check whether any PIV applet matching `options` has at least one usable SSH identity.
///
/// # Errors
///
/// Returns an error if communicating with PC/SC fails.
pub fn probe_piv_identities(options: &PivOptions) -> Result<bool, std::io::Error> {
    ssh_piv::probe_identities(&options.card_filter(), options.slots.as_deref())
        .map_err(|err| std::io::Error::other(err.to_string()))
}

/// Check whether any `OpenPGP` applet matching `options` has at least one usable SSH identity.
///
/// # Errors
///
/// Returns an error if communicating with PC/SC fails.
pub fn probe_openpgp_identities(options: &OpenPgpOptions) -> Result<bool, std::io::Error> {
    ssh_openpgp::probe_identities(&options.card_filter())
        .map_err(|err| std::io::Error::other(err.to_string()))
}

/// Check whether any `OpenPGP` applet matching `options` has at least one usable GPG key
/// across the Sign, Decrypt, and Auth slots.
///
/// # Errors
///
/// Returns an error if communicating with PC/SC fails.
pub fn probe_openpgp_gpg_keys(options: &OpenPgpOptions) -> Result<bool, std::io::Error> {
    OpenPgpCard::probe_keys(&options.card_filter(), &GPG_OPENPGP_SLOTS)
        .map_err(|err| std::io::Error::other(err.to_string()))
}

fn bind_unix_socket(path: &Path) -> Result<UnixListener, std::io::Error> {
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

async fn disconnect_all(
    agents: &[Arc<dyn ProtocolAgent>],
    pin_provider: &dyn pinentry::PinProvider,
) {
    for agent in agents {
        agent.reset_on_idle().await;
    }
    pin_provider.clear_cache();
}

async fn serve_protocols(
    servers: Vec<(UnixListener, Arc<dyn ProtocolAgent>)>,
) -> Result<(), std::io::Error> {
    if servers.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "at least one protocol listener must be provided",
        ));
    }

    let mut join_set = JoinSet::new();
    for (listener, agent) in servers {
        join_set.spawn(agent.serve(listener));
    }

    let result = match join_set.join_next().await {
        Some(Ok(res)) => res,
        Some(Err(join_err)) => Err(std::io::Error::other(format!(
            "protocol server task failed: {join_err}"
        ))),
        None => Ok(()),
    };
    join_set.abort_all();
    result
}

/// Bind the requested protocol sockets and serve them concurrently.
///
/// Each bound socket is created with mode `0o600`. All active protocols share the same
/// smart-card sessions, PIN cache, pinentry integration, and idle timer.
///
/// # Errors
///
/// Returns [`std::io::ErrorKind::InvalidInput`] if `sockets` is empty or a requested protocol's
/// required applet options are missing, or any I/O error raised while binding sockets or serving
/// connections.
pub async fn run_protocols(
    sockets: ProtocolSockets,
    options: AgentOptions,
) -> Result<(), std::io::Error> {
    if sockets.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "at least one protocol socket must be provided",
        ));
    }
    for protocol in sockets.0.keys() {
        protocol.validate_options(&options)?;
    }

    let mut listeners = ProtocolListeners::new();
    for (protocol, path) in sockets.0 {
        let socket_name = path.to_string_lossy().into_owned();
        let listener = bind_unix_socket(&path)?;
        listeners.insert(
            protocol,
            ProtocolListener::new(listener).with_socket_name(socket_name),
        );
    }

    run_with_listeners(listeners, options).await
}

async fn run_with_idle_management(
    servers: Vec<(UnixListener, Arc<dyn ProtocolAgent>)>,
    pin_provider: Arc<dyn pinentry::PinProvider>,
    idle_tracker: IdleTracker,
    active_timeout: Option<Duration>,
    exit_on_idle: bool,
) -> Result<(), std::io::Error> {
    let agents: Arc<[Arc<dyn ProtocolAgent>]> =
        servers.iter().map(|(_, agent)| Arc::clone(agent)).collect();

    let Some(timeout) = active_timeout else {
        return serve_protocols(servers).await;
    };

    if exit_on_idle {
        let server = serve_protocols(servers);
        return run_with_idle_exit(server, &idle_tracker, timeout, move || async move {
            disconnect_all(&agents, pin_provider.as_ref()).await;
        })
        .await;
    }

    let idle_agents = Arc::clone(&agents);
    let idle_pin_provider = Arc::clone(&pin_provider);
    let _idle_guard = AbortOnDrop(tokio::spawn(run_idle_disconnect_loop(
        idle_tracker,
        timeout,
        move || {
            let idle_agents = Arc::clone(&idle_agents);
            let idle_pin_provider = Arc::clone(&idle_pin_provider);
            async move {
                debug!(
                    ?timeout,
                    "idle timeout elapsed; disconnecting persistent session"
                );
                disconnect_all(&idle_agents, idle_pin_provider.as_ref()).await;
            }
        },
    )));

    let result = serve_protocols(servers).await;
    disconnect_all(&agents, pin_provider.as_ref()).await;
    result
}

/// Serve the requested pre-bound protocol listeners concurrently.
///
/// All active protocols share the same smart-card sessions, PIN cache, pinentry
/// integration, and idle timer. When a listener's `socket_name` is `None`, protocols
/// that report it fall back to the listener's local socket path if available.
///
/// # Errors
///
/// Returns [`std::io::ErrorKind::InvalidInput`] if `listeners` is empty or a requested protocol's
/// required applet options are missing, or any I/O error raised while serving connections.
pub async fn run_with_listeners(
    listeners: ProtocolListeners,
    options: AgentOptions,
) -> Result<(), std::io::Error> {
    if listeners.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "at least one protocol listener must be provided",
        ));
    }
    for protocol in listeners.0.keys() {
        protocol.validate_options(&options)?;
    }

    let AgentOptions {
        piv,
        openpgp,
        pinentry_binary,
        connection_mode,
        idle_timeout,
        exit_on_idle,
        pin_cache,
        gpg_version,
    } = options;
    let pinentry = pinentry::SystemPinentry::new(pinentry_binary);
    let (pin_provider, _pin_cache_sweeper_guard): (
        Arc<dyn pinentry::PinProvider>,
        Option<AbortOnDrop>,
    ) = match pin_cache {
        PinCacheStrategy::None => (Arc::new(pinentry::DirectPinProvider::new(pinentry)), None),
        PinCacheStrategy::Memory { ttl, max_ttl } => {
            let (provider, sweeper) =
                pin_cache::MemoryCachedPinProvider::new(pinentry, ttl, max_ttl);
            (Arc::new(provider), Some(sweeper))
        }
        PinCacheStrategy::Pinentry => (
            Arc::new(pinentry::ExternalCachedPinProvider::new(pinentry)),
            None,
        ),
    };
    let idle_tracker = IdleTracker::new();

    let ctx = AgentContext {
        piv: piv.map(|opts| {
            let filter = opts.card_filter();
            PivCard::new(
                filter,
                opts.slots,
                Arc::clone(&pin_provider),
                connection_mode,
            )
        }),
        openpgp: openpgp.map(|opts| {
            let filter = opts.card_filter();
            OpenPgpCard::new(filter, Arc::clone(&pin_provider), connection_mode)
        }),
        pin_provider: Arc::clone(&pin_provider),
        idle_tracker: idle_tracker.clone(),
        gpg_version: gpg_version.unwrap_or_else(|| DEFAULT_GPG_VERSION.to_owned()),
    };

    let mut servers = Vec::with_capacity(listeners.0.len());
    for (protocol, entry) in listeners.0 {
        let socket_name = entry.resolved_socket_name();
        let agent = protocol.build(&ctx, socket_name)?;
        servers.push((entry.listener, agent));
    }

    let active_timeout = if connection_mode == ConnectionMode::Persistent {
        idle_timeout.filter(|timeout| !timeout.is_zero())
    } else {
        None
    };

    run_with_idle_management(
        servers,
        pin_provider,
        idle_tracker,
        active_timeout,
        exit_on_idle,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{
        AgentOptions, AppletSupport, ConnectionMode, OpenPgpOptions, PinCacheStrategy, PivOptions,
        Protocol, ProtocolListener, ProtocolListeners, ProtocolSockets, parse_duration,
        parse_gpg_version, parse_serial, run_protocols, run_with_listeners,
    };
    use crate::Serial;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    struct RemoveFileOnDrop(PathBuf);

    impl Drop for RemoveFileOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn parse_serial_accepts_decimal_and_hex_and_rejects_zero_and_invalid() {
        assert_eq!(
            parse_serial("12345678"),
            Ok(Serial::new(12_345_678).unwrap())
        );
        assert_eq!(parse_serial(" 42 "), Ok(Serial::new(42).unwrap()));
        assert_eq!(
            parse_serial("0x37806840"),
            Ok(Serial::new(0x3780_6840).unwrap())
        );
        assert_eq!(
            parse_serial("0X000102030405060708090a0b0c0d0e0f"),
            Ok(Serial::new(0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0f).unwrap())
        );
        assert_eq!(
            parse_serial("0xffffffffffffffffffffffffffffffff"),
            Ok(Serial::new(u128::MAX).unwrap())
        );

        for invalid in [
            "",
            "   ",
            "0",
            "0x0",
            "0X0000",
            "0x",
            "0X",
            "-1",
            "+123",
            "0x+1",
            "abc",
            "123abc",
            "0x123g",
            "340282366920938463463374607431768211456", // u128::MAX + 1
            "0x100000000000000000000000000000000",
        ] {
            assert!(
                parse_serial(invalid).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[test]
    fn parse_duration_accepts_valid_inputs() {
        assert_eq!(parse_duration("0"), Ok(Duration::ZERO));
        assert_eq!(parse_duration("0s"), Ok(Duration::ZERO));
        assert_eq!(parse_duration("0m"), Ok(Duration::ZERO));
        assert_eq!(parse_duration("0h"), Ok(Duration::ZERO));
        assert_eq!(parse_duration("30"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("300"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("10m"), Ok(Duration::from_mins(10)));
        assert_eq!(parse_duration("30m"), Ok(Duration::from_mins(30)));
        assert_eq!(parse_duration("2h"), Ok(Duration::from_hours(2)));
        assert_eq!(parse_duration("1h30m"), Ok(Duration::from_mins(90)));
        assert_eq!(parse_duration("1h30m15s"), Ok(Duration::from_secs(5415)));
        assert_eq!(parse_duration(" 45s "), Ok(Duration::from_secs(45)));
    }

    #[test]
    fn parse_duration_rejects_invalid_inputs() {
        for invalid in [
            "",
            "   ",
            "-5s",
            "-1",
            "+5s",
            "s",
            "m",
            "h",
            "5d",
            "10ms",
            "1.5m",
            "1h30",
            "abc",
            "18446744073709551615m",
            "999999999999999999999999h",
        ] {
            assert!(
                parse_duration(invalid).is_err(),
                "expected '{invalid}' to fail parsing"
            );
        }
    }

    #[tokio::test]
    async fn run_with_listener_exits_cleanly_on_idle_in_socket_activated_mode() {
        let socket_path =
            std::env::temp_dir().join(format!("smith-agent-idle-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket_path);
        let _cleanup = RemoveFileOnDrop(socket_path.clone());
        let listener = UnixListener::bind(&socket_path).unwrap();

        let client_path = socket_path.clone();
        let client_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let stream = UnixStream::connect(&client_path).await.unwrap();
            stream.writable().await.unwrap();
            // SSH_AGENTC_REQUEST_IDENTITIES (length = 1, type = 11)
            let req = [0_u8, 0, 0, 1, 11];
            let written = stream.try_write(&req).unwrap();
            assert_eq!(written, req.len());

            stream.readable().await.unwrap();
            let mut buf = [0_u8; 32];
            let n = stream.try_read(&mut buf).unwrap();
            assert!(n >= 5, "expected SSH agent identities answer");
        });

        let start = Instant::now();
        let result = run_with_listeners(
            ProtocolListeners::new().with(Protocol::Ssh, listener),
            AgentOptions {
                connection_mode: ConnectionMode::Persistent,
                idle_timeout: Some(Duration::from_millis(80)),
                exit_on_idle: true,
                ..Default::default()
            },
        )
        .await;

        client_task.await.unwrap();
        assert!(result.is_ok());
        assert!(
            start.elapsed() >= Duration::from_millis(100),
            "expected SSH agent request at 40ms to reset 80ms idle timer, elapsed: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn run_protocols_and_run_with_listeners_reject_empty_protocols() {
        let err = run_protocols(ProtocolSockets::default(), AgentOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let err = run_with_listeners(ProtocolListeners::default(), AgentOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn run_protocols_and_run_with_listeners_reject_gpg_without_openpgp() {
        let pid = std::process::id();
        let gpg_path = std::env::temp_dir().join(format!("smith-agent-gpg-noop-{pid}.sock"));
        let _ = std::fs::remove_file(&gpg_path);
        let _gpg_cleanup = RemoveFileOnDrop(gpg_path.clone());

        let err = run_protocols(
            ProtocolSockets::new().with(Protocol::Gpg, &gpg_path),
            AgentOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            !gpg_path.exists(),
            "run_protocols should validate options before binding sockets"
        );

        let gpg_listener = UnixListener::bind(&gpg_path).unwrap();
        let err = run_with_listeners(
            ProtocolListeners::new().with(Protocol::Gpg, gpg_listener),
            AgentOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn run_with_listeners_serves_ssh_and_gpg_concurrently_with_shared_idle_timer() {
        let pid = std::process::id();
        let ssh_path = std::env::temp_dir().join(format!("smith-agent-dual-ssh-{pid}.sock"));
        let gpg_path = std::env::temp_dir().join(format!("smith-agent-dual-gpg-{pid}.sock"));
        let _ = std::fs::remove_file(&ssh_path);
        let _ = std::fs::remove_file(&gpg_path);
        let _ssh_cleanup = RemoveFileOnDrop(ssh_path.clone());
        let _gpg_cleanup = RemoveFileOnDrop(gpg_path.clone());

        let ssh_listener = UnixListener::bind(&ssh_path).unwrap();
        let gpg_listener = UnixListener::bind(&gpg_path).unwrap();

        let ssh_client_path = ssh_path.clone();
        let gpg_client_path = gpg_path.clone();
        let client_task = tokio::spawn(async move {
            // At 50ms: GPG request resets the 120ms idle timer without touching PC/SC.
            tokio::time::sleep(Duration::from_millis(50)).await;
            let gpg_stream = UnixStream::connect(&gpg_client_path).await.unwrap();
            let (read_half, mut write_half) = gpg_stream.into_split();
            let mut reader = BufReader::new(read_half);

            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert!(
                line.starts_with("OK"),
                "expected Assuan greeting, got {line:?}"
            );

            write_half.write_all(b"NOP\n").await.unwrap();
            write_half.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("OK"), "expected OK for NOP, got {line:?}");

            write_half.write_all(b"GETINFO version\n").await.unwrap();
            write_half.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(
                line.starts_with("D "),
                "expected version data line for GETINFO version, got {line:?}"
            );
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(
                line.starts_with("OK"),
                "expected OK after GETINFO version, got {line:?}"
            );

            write_half.write_all(b"BYE\n").await.unwrap();
            write_half.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("OK"), "expected OK for BYE, got {line:?}");
            drop(write_half);
            drop(reader);

            // At 110ms (60ms later): SSH request resets the same 120ms idle timer.
            tokio::time::sleep(Duration::from_millis(60)).await;
            let ssh_stream = UnixStream::connect(&ssh_client_path).await.unwrap();
            ssh_stream.writable().await.unwrap();
            // SSH_AGENTC_REQUEST_IDENTITIES (length = 1, type = 11)
            let req = [0_u8, 0, 0, 1, 11];
            let written = ssh_stream.try_write(&req).unwrap();
            assert_eq!(written, req.len());

            ssh_stream.readable().await.unwrap();
            let mut buf = [0_u8; 32];
            let n = ssh_stream.try_read(&mut buf).unwrap();
            assert!(n >= 5, "expected SSH agent response");
        });

        let start = Instant::now();
        let result = run_with_listeners(
            ProtocolListeners::new()
                .with(Protocol::Ssh, ssh_listener)
                .with(
                    Protocol::Gpg,
                    ProtocolListener::new(gpg_listener)
                        .with_socket_name(gpg_path.to_string_lossy().into_owned()),
                ),
            AgentOptions {
                openpgp: Some(OpenPgpOptions::new("mock-reader")),
                connection_mode: ConnectionMode::Persistent,
                idle_timeout: Some(Duration::from_millis(120)),
                exit_on_idle: true,
                ..Default::default()
            },
        )
        .await;

        client_task.await.unwrap();
        assert!(result.is_ok());
        assert!(
            start.elapsed() >= Duration::from_millis(200),
            "expected SSH (50ms) and GPG (110ms) requests to both reset 120ms shared idle timer, elapsed: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn parse_gpg_version_accepts_valid_and_rejects_invalid_inputs() {
        assert_eq!(parse_gpg_version("2.4.0"), Ok("2.4.0".to_owned()));
        assert_eq!(parse_gpg_version("2.4.9"), Ok("2.4.9".to_owned()));
        assert_eq!(
            parse_gpg_version("2.5.1-beta1"),
            Ok("2.5.1-beta1".to_owned())
        );
        assert_eq!(parse_gpg_version(" 2.4.9 "), Ok("2.4.9".to_owned()));

        for invalid in [
            "",
            "   ",
            "2",
            "2.4",
            "2.4.x",
            "a.b.c",
            "-2.4.0",
            "2.4.9 extra",
            "2.4.9\nOK",
        ] {
            assert!(
                parse_gpg_version(invalid).is_err(),
                "expected '{invalid}' to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn run_with_listeners_reports_configured_gpg_version() {
        let gpg_path = std::env::temp_dir().join(format!(
            "smith-agent-gpg-version-test-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&gpg_path);
        let _gpg_guard = RemoveFileOnDrop(gpg_path.clone());

        let gpg_listener = UnixListener::bind(&gpg_path).unwrap();
        let client_path = gpg_path.clone();

        let client_task = tokio::spawn(async move {
            let stream = UnixStream::connect(&client_path).await.unwrap();
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);

            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("OK"));

            for cmd in ["GETINFO version\n", "SCD GETINFO version\n"] {
                write_half.write_all(cmd.as_bytes()).await.unwrap();
                write_half.flush().await.unwrap();
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line.trim_end(), "D 2.5.1");
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line.trim_end(), "OK");
            }

            write_half.write_all(b"BYE\n").await.unwrap();
            write_half.flush().await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("OK"));
        });

        let result = run_with_listeners(
            ProtocolListeners::new().with(Protocol::Gpg, gpg_listener),
            AgentOptions {
                openpgp: Some(OpenPgpOptions::new("mock-reader")),
                connection_mode: ConnectionMode::Persistent,
                idle_timeout: Some(Duration::from_millis(80)),
                exit_on_idle: true,
                gpg_version: Some("2.5.1".to_owned()),
                ..Default::default()
            },
        )
        .await;

        client_task.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn run_with_listeners_with_memory_pin_cache_runs_in_persistent_and_ephemeral_modes() {
        // Persistent mode with memory PIN cache and exit_on_idle: starts sweeper, serves request,
        // and exits cleanly when idle (aborting sweeper via AbortOnDrop).
        let persistent_path = std::env::temp_dir().join(format!(
            "smith-agent-memcache-persistent-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&persistent_path);
        let _persistent_cleanup = RemoveFileOnDrop(persistent_path.clone());
        let persistent_listener = UnixListener::bind(&persistent_path).unwrap();

        let client_path = persistent_path.clone();
        let client_task = tokio::spawn(async move {
            let stream = UnixStream::connect(&client_path).await.unwrap();
            stream.writable().await.unwrap();
            let req = [0_u8, 0, 0, 1, 11];
            assert_eq!(stream.try_write(&req).unwrap(), req.len());
            stream.readable().await.unwrap();
            let mut buf = [0_u8; 32];
            assert!(stream.try_read(&mut buf).unwrap() >= 5);
        });

        let result = run_with_listeners(
            ProtocolListeners::new().with(Protocol::Ssh, persistent_listener),
            AgentOptions {
                connection_mode: ConnectionMode::Persistent,
                idle_timeout: Some(Duration::from_millis(60)),
                exit_on_idle: true,
                pin_cache: PinCacheStrategy::Memory {
                    ttl: Duration::from_millis(30),
                    max_ttl: Some(Duration::from_millis(60)),
                },
                ..Default::default()
            },
        )
        .await;
        client_task.await.unwrap();
        assert!(result.is_ok());

        // Ephemeral mode with idle_timeout=None and memory PIN cache: starts sweeper, serves
        // request, and cleans up cleanly when cancelled.
        let ephemeral_path = std::env::temp_dir().join(format!(
            "smith-agent-memcache-ephemeral-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&ephemeral_path);
        let _ephemeral_cleanup = RemoveFileOnDrop(ephemeral_path.clone());
        let ephemeral_listener = UnixListener::bind(&ephemeral_path).unwrap();

        let server_task = tokio::spawn(run_with_listeners(
            ProtocolListeners::new().with(Protocol::Ssh, ephemeral_listener),
            AgentOptions {
                connection_mode: ConnectionMode::Ephemeral,
                idle_timeout: None,
                exit_on_idle: false,
                pin_cache: PinCacheStrategy::Memory {
                    ttl: Duration::from_millis(30),
                    max_ttl: None,
                },
                ..Default::default()
            },
        ));

        let stream = UnixStream::connect(&ephemeral_path).await.unwrap();
        stream.writable().await.unwrap();
        let req = [0_u8, 0, 0, 1, 11];
        assert_eq!(stream.try_write(&req).unwrap(), req.len());
        stream.readable().await.unwrap();
        let mut buf = [0_u8; 32];
        assert!(stream.try_read(&mut buf).unwrap() >= 5);

        server_task.abort();
        let err = server_task.await.unwrap_err();
        assert!(err.is_cancelled());
    }

    #[test]
    fn protocol_age_metadata_and_applets() {
        assert_eq!(
            Protocol::ALL,
            &[Protocol::Ssh, Protocol::Gpg, Protocol::Age]
        );
        assert_eq!(Protocol::Age.name(), "age");
        assert_eq!(Protocol::from_name("age"), Some(Protocol::Age));
        assert_eq!(Protocol::from_name("AGE"), Some(Protocol::Age));

        let support = Protocol::Age.supported_applets();
        assert_eq!(
            support,
            AppletSupport {
                piv: true,
                openpgp: false,
            }
        );
        assert!(support.requires_piv());
        assert!(!support.requires_openpgp());
    }

    #[tokio::test]
    async fn run_with_listeners_age_requires_piv_options() {
        let age_path = std::env::temp_dir().join(format!(
            "smith-agent-age-missing-piv-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&age_path);
        let _age_guard = RemoveFileOnDrop(age_path.clone());
        let age_listener = UnixListener::bind(&age_path).unwrap();

        let err = run_with_listeners(
            ProtocolListeners::new().with(Protocol::Age, age_listener),
            AgentOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("age protocol requires PIV options")
        );
    }

    #[tokio::test]
    async fn run_with_listeners_age_serves_and_exits_on_idle() {
        let age_path =
            std::env::temp_dir().join(format!("smith-agent-age-idle-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&age_path);
        let _age_guard = RemoveFileOnDrop(age_path.clone());
        let age_listener = UnixListener::bind(&age_path).unwrap();

        let client_path = age_path.clone();
        let client_task = tokio::spawn(async move {
            let mut stream = UnixStream::connect(&client_path).await.unwrap();
            stream.write_all(b"unknown\n").await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let result = run_with_listeners(
            ProtocolListeners::new().with(Protocol::Age, age_listener),
            AgentOptions {
                piv: Some(PivOptions::new("mock-reader")),
                connection_mode: ConnectionMode::Persistent,
                idle_timeout: Some(Duration::from_millis(60)),
                exit_on_idle: true,
                ..Default::default()
            },
        )
        .await;

        client_task.await.unwrap();
        assert!(result.is_ok());
    }
}
