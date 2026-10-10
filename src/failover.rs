//! SMB steps core's `mount_converge` delegates during a failover.
//!
//! Core elects the source, owns the autofs map, and sequences hosts. This
//! module holds only what needs CIFS grammar:
//!
//! - `smb.server-health` — on a client: is the mountpoint served by the
//!   expected share, and does a timed read complete.
//! - `smb.consumer-remount` — on a client: move a pinned mount (one that does
//!   not follow the autofs map) from one share to another around its
//!   consumers, rolling back on any failure.
//!
//! Credentials are an inline username plus an orca secret holding the
//! password. The password reaches `mount.cifs` through its `PASSWD`
//! environment variable, never argv or a file.
#![allow(clippy::disallowed_types)]

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use plugin_toolkit::prelude::*;
use plugin_toolkit::process::Command;
use plugin_toolkit::storage::{Health, MountEntry};

/// Default CIFS options for a pinned re-mount: SMB 3.1.1, soft.
pub const PINNED_CIFS_OPTIONS: &str = "vers=3.1.1,soft";

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Option keys that carry identity; they come from `username`/`domain` and
/// the password secret, never from `options`.
const CREDENTIAL_KEYS: &[&str] = &[
    "username",
    "user",
    "password",
    "pass",
    "password2",
    "credentials",
    "cred",
    "guest",
    "domain",
    "dom",
    "workgroup",
];

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Runs a blocking call on its own thread and awaits it without blocking the
/// runtime. A call that never returns leaks its thread (it is stuck in the
/// kernel on a dead mount) and yields `None` at the deadline.
async fn off_thread<T: Send + 'static>(
    deadline: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let slot: Arc<Mutex<Option<T>>> = Arc::new(Mutex::new(None));
    let writer = Arc::clone(&slot);
    std::thread::spawn(move || {
        let v = f();
        if let Ok(mut g) = writer.lock() {
            *g = Some(v);
        }
    });
    let poll = async move {
        loop {
            if let Some(v) = slot.lock().ok().and_then(|mut g| g.take()) {
                return v;
            }
            plugin_toolkit::time::sleep(Duration::from_millis(25)).await;
        }
    };
    plugin_toolkit::time::timeout(deadline, poll).await
}

/// Server state as seen through a timed read of one of its mounts.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "snake_case")]
pub enum ServerHealth {
    /// Reads complete within the budget.
    Healthy,
    /// The mount exists but reads hang.
    Wedged,
    /// Reads fail fast.
    Down,
    /// The probe itself was inconclusive.
    Unknown,
}

impl ServerHealth {
    pub fn warrants_failover(self) -> bool {
        matches!(self, ServerHealth::Wedged | ServerHealth::Down)
    }
}

pub fn classify(h: Health) -> ServerHealth {
    match h {
        Health::Ok | Health::WriteDenied => ServerHealth::Healthy,
        Health::Stale | Health::Timeout => ServerHealth::Wedged,
        Health::Error => ServerHealth::Down,
        _ => ServerHealth::Unknown,
    }
}

/// Read-only timed probe (no marker write); still pending past its budget
/// reports `Wedged`.
pub async fn probe_read(mountpoint: &str) -> ServerHealth {
    let mp = mountpoint.to_string();
    off_thread(PROBE_TIMEOUT + Duration::from_secs(2), move || {
        plugin_toolkit::storage::probe_health(&mp, PROBE_TIMEOUT)
    })
    .await
    .map_or(ServerHealth::Wedged, classify)
}

// ═══════════════════════════════════════════════════════════════════════════
// Sources and server identity
// ═══════════════════════════════════════════════════════════════════════════

/// An SMB source, `//host/share`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmbSource {
    pub host: String,
    pub share: String,
}

impl SmbSource {
    pub fn parse(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("//")?;
        let (host, share) = rest.split_once('/')?;
        let share = share.trim_end_matches('/');
        (!host.is_empty() && !share.is_empty() && !share.contains('/')).then(|| SmbSource {
            host: host.to_string(),
            share: share.to_string(),
        })
    }

    fn required(what: &str, s: &str) -> Result<Self> {
        let src = Self::parse(s)
            .with_context(|| format!("{what} '{s}' is not an SMB source (//host/share)"))?;
        if s.chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == ',')
        {
            bail!("{what} '{s}' is not a clean SMB source");
        }
        Ok(src)
    }

    /// SMB share names are case-insensitive.
    fn same_share(&self, other: &SmbSource) -> bool {
        self.share.eq_ignore_ascii_case(&other.share)
    }
}

impl std::fmt::Display for SmbSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "//{}/{}", self.host, self.share)
    }
}

/// Addresses for `host`, off the runtime thread. A failed, timed-out or empty
/// lookup is an error: unresolved names compared as text could call two
/// servers the same, or one server two.
async fn resolve_live(host: &str) -> Result<BTreeSet<String>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(BTreeSet::from([ip.to_string()]));
    }
    let q = host.to_string();
    let addrs = off_thread(RESOLVE_TIMEOUT, move || {
        use std::net::ToSocketAddrs;
        (q.as_str(), 0)
            .to_socket_addrs()
            .map(|it| it.map(|sa| sa.ip().to_string()).collect::<BTreeSet<_>>())
    })
    .await
    .with_context(|| format!("resolving '{host}' timed out; refusing"))?
    .with_context(|| format!("cannot resolve '{host}'; refusing"))?;
    if addrs.is_empty() {
        bail!("'{host}' resolved to no addresses; refusing");
    }
    Ok(addrs)
}

async fn same_server<H: Host>(h: &H, a: &str, b: &str) -> Result<bool> {
    if a.eq_ignore_ascii_case(b) {
        return Ok(true);
    }
    Ok(!h.resolve(a).await?.is_disjoint(&h.resolve(b).await?))
}

fn smb_layers<'a>(mounts: &'a [MountEntry], mountpoint: &str) -> Vec<&'a MountEntry> {
    mounts
        .iter()
        .filter(|m| m.mountpoint == mountpoint && crate::SMB_FSTYPES.contains(&m.fstype.as_str()))
        .collect()
}

/// Devices of SMB layers at `mountpoint` that are not `want`.
async fn foreign_layers<H: Host>(
    h: &H,
    mounts: &[MountEntry],
    mountpoint: &str,
    want: &SmbSource,
) -> Result<Vec<String>> {
    let mut foreign = Vec::new();
    for m in smb_layers(mounts, mountpoint) {
        let ok = match SmbSource::parse(&m.source) {
            Some(s) => s.same_share(want) && same_server(h, &s.host, &want.host).await?,
            None => false,
        };
        if !ok {
            foreign.push(m.source.clone());
        }
    }
    Ok(foreign)
}

// ═══════════════════════════════════════════════════════════════════════════
// Host seam
// ═══════════════════════════════════════════════════════════════════════════

/// Host operations; [`LiveHost`] in production, a fake in tests.
pub(crate) trait Host {
    async fn run(&self, argv: &[String]) -> Result<()>;
    /// Runs `argv` with the password from orca secret `secret` in `PASSWD`.
    async fn run_with_password(&self, argv: &[String], secret: &str) -> Result<()>;
    /// Runs a read-only query; returns `(exit success, stdout)`.
    async fn query(&self, argv: &[String]) -> Result<(bool, String)>;
    /// Unmounts every layer at `mountpoint`; returns layers removed.
    async fn drain(&self, mountpoint: &str) -> Result<u32>;
    async fn mounts(&self) -> Result<Vec<MountEntry>>;
    async fn probe(&self, mountpoint: &str) -> ServerHealth;
    async fn resolve(&self, host: &str) -> Result<BTreeSet<String>>;
    fn secret_exists(&self, name: &str) -> Result<bool>;
}

pub(crate) struct LiveHost;

async fn spawn(cmd: Command, argv: &[String]) -> Result<()> {
    let out = cmd
        .output()
        .await
        .with_context(|| format!("failed to spawn '{}'", argv[0]))?;
    if !out.status.success {
        bail!(
            "`{}` failed: {}",
            argv.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

fn command(argv: &[String]) -> Result<Command> {
    let (bin, rest) = argv.split_first().context("empty command")?;
    Ok(Command::new(bin).args(rest))
}

/// Layers stacked at a mountpoint can exceed the normal one; past this many
/// something keeps re-mounting and draining will not converge.
const MAX_DRAIN_LAYERS: u32 = 16;

impl Host for LiveHost {
    async fn run(&self, argv: &[String]) -> Result<()> {
        spawn(command(argv)?, argv).await
    }

    async fn run_with_password(&self, argv: &[String], secret: &str) -> Result<()> {
        let password = plugin_toolkit::secrets::get_required(secret)?;
        spawn(command(argv)?.env("PASSWD", password), argv).await
    }

    async fn query(&self, argv: &[String]) -> Result<(bool, String)> {
        let out = command(argv)?
            .output()
            .await
            .with_context(|| format!("failed to spawn '{}'", argv[0]))?;
        Ok((
            out.status.success,
            String::from_utf8_lossy(&out.stdout).into_owned(),
        ))
    }

    async fn drain(&self, mountpoint: &str) -> Result<u32> {
        let mut popped = 0;
        loop {
            let present = !smb_layers(&self.mounts().await?, mountpoint).is_empty();
            if !present {
                return Ok(popped);
            }
            if popped >= MAX_DRAIN_LAYERS {
                bail!("drain {mountpoint}: still mounted after {popped} layer(s)");
            }
            self.run(&argv(&["umount", "-l", mountpoint])).await?;
            popped += 1;
        }
    }

    async fn mounts(&self) -> Result<Vec<MountEntry>> {
        crate::list_mounts().map_err(|e| anyhow!("{e}"))
    }

    async fn probe(&self, mountpoint: &str) -> ServerHealth {
        probe_read(mountpoint).await
    }

    async fn resolve(&self, host: &str) -> Result<BTreeSet<String>> {
        resolve_live(host).await
    }

    fn secret_exists(&self, name: &str) -> Result<bool> {
        plugin_toolkit::secrets::exists(name)
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// smb.server-health
// ═══════════════════════════════════════════════════════════════════════════

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct ProbeArgs {
    /// Share the mountpoint must be served by (`//host/share`).
    #[arg(long)]
    pub source: String,
    #[arg(long)]
    pub mountpoint: String,
}

#[derive(
    Debug,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct ProbeOutput {
    pub source: String,
    pub mountpoint: String,
    /// Unix seconds.
    pub at: u64,
    pub health: ServerHealth,
    pub warrants_failover: bool,
}

/// Probes first (which triggers an autofs mount), then requires every SMB
/// layer at the mountpoint to come from `source`.
pub(crate) async fn server_health<H: Host>(h: &H, a: &ProbeArgs) -> Result<ProbeOutput> {
    let want = SmbSource::required("source", &a.source)?;
    let health = h.probe(&a.mountpoint).await;
    let mounts = h.mounts().await?;
    if smb_layers(&mounts, &a.mountpoint).is_empty() {
        bail!("nothing SMB is mounted at '{}'", a.mountpoint);
    }
    let foreign = foreign_layers(h, &mounts, &a.mountpoint, &want).await?;
    if !foreign.is_empty() {
        bail!(
            "'{}' is served by {}, not {want}",
            a.mountpoint,
            foreign.join(", ")
        );
    }
    Ok(ProbeOutput {
        source: want.to_string(),
        mountpoint: a.mountpoint.clone(),
        at: unix_now(),
        health,
        warrants_failover: health.warrants_failover(),
    })
}

/// **Classify an SMB share by a timed read of its mount** (read-only, no
/// write probe): `healthy`, `wedged`, `down`, or `unknown`. Errors when the
/// mountpoint is not served by `source` or a host does not resolve.
#[orca_tool(domain = "smb", verb = "server-health")]
async fn smb_server_health(args: ProbeArgs, _ctx: &ToolCtx) -> Result<ProbeOutput> {
    server_health(&LiveHost, &args).await
}

// ═══════════════════════════════════════════════════════════════════════════
// smb.consumer-remount
// ═══════════════════════════════════════════════════════════════════════════

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "snake_case")]
pub enum ConsumerKind {
    /// Proxmox CT, by numeric id.
    Pct,
    /// systemd unit.
    Systemd,
    /// Docker container, by name.
    Docker,
}

/// Something whose bind of the mountpoint is fixed at start, so it must be
/// stopped and started around the remount.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct Consumer {
    pub kind: ConsumerKind,
    pub id: String,
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

fn plain_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-' | ':'))
}

impl Consumer {
    /// The id becomes one argv element; this keeps it from reading as a flag
    /// or naming anything but a single target.
    pub fn validate(&self) -> Result<()> {
        let ok = match self.kind {
            ConsumerKind::Pct => !self.id.is_empty() && self.id.chars().all(|c| c.is_ascii_digit()),
            ConsumerKind::Systemd | ConsumerKind::Docker => plain_name(&self.id),
        };
        if !ok {
            bail!(
                "consumer {:?} id '{}' is not a valid target",
                self.kind,
                self.id
            );
        }
        Ok(())
    }

    fn status_argv(&self) -> Vec<String> {
        match self.kind {
            ConsumerKind::Pct => argv(&["pct", "status", &self.id]),
            ConsumerKind::Systemd => argv(&["systemctl", "is-active", &self.id]),
            ConsumerKind::Docker => {
                argv(&["docker", "inspect", "-f", "{{.State.Running}}", &self.id])
            }
        }
    }

    fn is_running(&self, success: bool, stdout: &str) -> bool {
        let out = stdout.trim();
        match self.kind {
            ConsumerKind::Pct => success && out == "status: running",
            ConsumerKind::Systemd => success && out == "active",
            ConsumerKind::Docker => success && out == "true",
        }
    }

    fn verb_argv(&self, verb: &str) -> Vec<String> {
        match self.kind {
            ConsumerKind::Pct => argv(&["pct", verb, &self.id]),
            ConsumerKind::Systemd => argv(&["systemctl", verb, &self.id]),
            ConsumerKind::Docker => argv(&["docker", verb, &self.id]),
        }
    }
}

/// Rejects anything that is not a comma list of plain `key` / `key=value`
/// tokens, and any credential option.
pub fn validate_options(opts: &str) -> Result<()> {
    for tok in opts.split(',') {
        let key = tok.split('=').next().unwrap_or("");
        if tok.is_empty()
            || !tok
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '=' | '.' | '_' | '-'))
        {
            bail!("mount option '{tok}' is not a plain key or key=value");
        }
        if CREDENTIAL_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
            bail!("'{key}' is set from username/domain/passwordSecret, not options");
        }
    }
    Ok(())
}

/// Identity for the mount: an inline username (and optional domain) plus the
/// orca secret holding the password.
#[derive(Debug, Clone)]
pub struct Identity {
    pub username: String,
    pub domain: Option<String>,
    pub password_secret: String,
}

impl Identity {
    fn validate(&self) -> Result<()> {
        let ok = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '$'))
        };
        if !ok(&self.username) {
            bail!(
                "username '{}' has characters a mount option cannot carry",
                self.username
            );
        }
        if let Some(d) = &self.domain {
            if !ok(d) {
                bail!("domain '{d}' has characters a mount option cannot carry");
            }
        }
        if self.password_secret.is_empty() {
            bail!("passwordSecret is required");
        }
        Ok(())
    }
}

/// `mount -t cifs` argv. The password is not here: it travels in `PASSWD`.
pub fn mount_argv(id: &Identity, options: &str, src: &SmbSource, mountpoint: &str) -> Vec<String> {
    let mut opts = format!("username={}", id.username);
    if let Some(d) = &id.domain {
        opts.push_str(&format!(",domain={d}"));
    }
    opts.push(',');
    opts.push_str(options);
    argv(&[
        "mount",
        "-t",
        "cifs",
        "-o",
        &opts,
        &src.to_string(),
        mountpoint,
    ])
}

fn clean_abs(what: &str, p: &str) -> Result<()> {
    if !p.starts_with('/')
        || p == "/"
        || p.split('/').any(|s| s == "..")
        || p.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("{what} '{p}' must be a clean absolute path");
    }
    Ok(())
}

fn default_options() -> String {
    PINNED_CIFS_OPTIONS.to_string()
}

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct RemountArgs {
    #[arg(long)]
    pub mountpoint: String,
    /// Share the mountpoint is on now (`//host/share`).
    #[arg(long)]
    pub from: String,
    /// Share to move it to.
    #[arg(long)]
    pub to: String,
    /// SMB user, passed inline as `username=`.
    #[arg(long)]
    pub username: String,
    #[arg(long)]
    #[serde(default)]
    pub domain: Option<String>,
    /// Orca secret holding the password; used for both shares.
    #[arg(long)]
    pub password_secret: String,
    /// CIFS options, without credential options.
    #[arg(long, default_value = PINNED_CIFS_OPTIONS)]
    #[serde(default = "default_options")]
    pub options: String,
    /// Consumers pinned to this mountpoint (JSON `{kind, id}` objects).
    #[arg(skip)]
    #[serde(default)]
    pub consumers: Vec<Consumer>,
    /// Run the plan. Without it the call returns the plan only.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

#[derive(
    Debug,
    Default,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct RemountOutput {
    pub dry_run: bool,
    /// Consumers that were running and so are stopped and started again.
    /// Stopped consumers are left stopped.
    pub was_running: Vec<Consumer>,
    pub plan: Vec<String>,
    pub completed: Vec<String>,
}

struct Prepared {
    to: SmbSource,
    secret: String,
    was_running: Vec<Consumer>,
    mount_to: Vec<String>,
    mount_from: Vec<String>,
}

async fn prepare<H: Host>(h: &H, a: &RemountArgs) -> Result<Prepared> {
    clean_abs("mountpoint", &a.mountpoint)?;
    let from = SmbSource::required("from", &a.from)?;
    let to = SmbSource::required("to", &a.to)?;
    validate_options(&a.options)?;
    let id = Identity {
        username: a.username.clone(),
        domain: a.domain.clone(),
        password_secret: a.password_secret.clone(),
    };
    id.validate()?;
    if !h.secret_exists(&id.password_secret)? {
        bail!("secret '{}' does not exist", id.password_secret);
    }
    for c in &a.consumers {
        c.validate()?;
    }
    if same_server(h, &from.host, &to.host).await? {
        bail!("'{from}' and '{to}' are on the same server");
    }
    let foreign = foreign_layers(h, &h.mounts().await?, &a.mountpoint, &from).await?;
    if !foreign.is_empty() {
        bail!(
            "'{}' is mounted from {}, not '{from}'; refusing to move it",
            a.mountpoint,
            foreign.join(", ")
        );
    }
    let mut was_running = Vec::new();
    for c in &a.consumers {
        let (ok, out) = h.query(&c.status_argv()).await?;
        if c.is_running(ok, &out) {
            was_running.push(c.clone());
        }
    }
    Ok(Prepared {
        mount_to: mount_argv(&id, &a.options, &to, &a.mountpoint),
        mount_from: mount_argv(&id, &a.options, &from, &a.mountpoint),
        secret: id.password_secret,
        to,
        was_running,
    })
}

fn plan_lines(a: &RemountArgs, p: &Prepared) -> Vec<String> {
    let mut plan: Vec<String> = p
        .was_running
        .iter()
        .map(|c| c.verb_argv("stop").join(" "))
        .collect();
    plan.push(format!("drain {}", a.mountpoint));
    plan.push(format!(
        "{} (PASSWD from secret {})",
        p.mount_to.join(" "),
        p.secret
    ));
    plan.push(format!(
        "verify {} served by {} and readable",
        a.mountpoint, p.to
    ));
    plan.extend(p.was_running.iter().map(|c| c.verb_argv("start").join(" ")));
    plan
}

async fn verify_on<H: Host>(h: &H, mountpoint: &str, want: &SmbSource) -> Result<()> {
    let health = h.probe(mountpoint).await;
    if health != ServerHealth::Healthy {
        bail!("'{mountpoint}' is {health:?} after the remount");
    }
    let mounts = h.mounts().await?;
    if smb_layers(&mounts, mountpoint).is_empty() {
        bail!("'{mountpoint}' is not mounted after the remount");
    }
    let foreign = foreign_layers(h, &mounts, mountpoint, want).await?;
    if !foreign.is_empty() {
        bail!(
            "'{mountpoint}' still has layers from {}",
            foreign.join(", ")
        );
    }
    Ok(())
}

/// Unmounts the target, remounts the source, and starts the consumers that
/// were running.
async fn rollback<H: Host>(h: &H, a: &RemountArgs, p: &Prepared) -> (Vec<String>, Vec<String>) {
    let (mut done, mut errs) = (Vec::new(), Vec::new());
    match h.drain(&a.mountpoint).await {
        Ok(_) => done.push(format!("drain {}", a.mountpoint)),
        Err(e) => errs.push(format!("{e:#}")),
    }
    match h.run_with_password(&p.mount_from, &p.secret).await {
        Ok(()) => done.push(p.mount_from.join(" ")),
        Err(e) => errs.push(format!("{e:#}")),
    }
    for c in &p.was_running {
        let start = c.verb_argv("start");
        match h.run(&start).await {
            Ok(()) => done.push(start.join(" ")),
            Err(e) => errs.push(format!("{e:#}")),
        }
    }
    (done, errs)
}

fn failed(
    step: &str,
    e: plugin_toolkit::anyhow::Error,
    completed: &[String],
    rollback: &[String],
    rollback_errors: &[String],
) -> plugin_toolkit::anyhow::Error {
    let list = |v: &[String]| {
        if v.is_empty() {
            "none".to_string()
        } else {
            v.join("; ")
        }
    };
    anyhow!(
        "{step}: {e:#}; completed: {}; rolled back: {}; rollback errors: {}",
        list(completed),
        list(rollback),
        list(rollback_errors)
    )
}

pub(crate) async fn consumer_remount<H: Host>(h: &H, a: &RemountArgs) -> Result<RemountOutput> {
    let p = prepare(h, a).await?;
    let mut out = RemountOutput {
        dry_run: !a.execute,
        was_running: p.was_running.clone(),
        plan: plan_lines(a, &p),
        completed: Vec::new(),
    };
    if !a.execute {
        return Ok(out);
    }
    for c in &p.was_running {
        let stop = c.verb_argv("stop");
        if let Err(e) = h.run(&stop).await {
            let (rb, rb_err) = rollback(h, a, &p).await;
            return Err(failed(&stop.join(" "), e, &out.completed, &rb, &rb_err));
        }
        out.completed.push(stop.join(" "));
    }
    let mut step = format!("drain {}", a.mountpoint);
    let mut r = h.drain(&a.mountpoint).await.map(|_| ());
    if r.is_ok() {
        out.completed.push(step.clone());
        step = p.mount_to.join(" ");
        r = h.run_with_password(&p.mount_to, &p.secret).await;
    }
    if r.is_ok() {
        out.completed.push(step.clone());
        step = format!("verify {}", a.mountpoint);
        r = verify_on(h, &a.mountpoint, &p.to).await;
    }
    if let Err(e) = r {
        let (rb, rb_err) = rollback(h, a, &p).await;
        return Err(failed(&step, e, &out.completed, &rb, &rb_err));
    }
    out.completed.push(step);
    let mut start_errs = Vec::new();
    for c in &p.was_running {
        let start = c.verb_argv("start");
        match h.run(&start).await {
            Ok(()) => out.completed.push(start.join(" ")),
            Err(e) => start_errs.push(format!("{e:#}")),
        }
    }
    if !start_errs.is_empty() {
        bail!(
            "remounted '{}' on {} but consumers did not start: {}; completed: {}",
            a.mountpoint,
            p.to,
            start_errs.join("; "),
            out.completed.join("; ")
        );
    }
    Ok(out)
}

/// [MUTATES STATE] **Move a pinned SMB mount to another share.** Core calls
/// this for each mountpoint whose consumers bind it at start. Records which
/// consumers are running, stops only those, drains every layer, mounts `to`
/// as `username` with the password from `passwordSecret` (via `PASSWD`, never
/// argv or a file), verifies the source and a read, and starts them again.
/// Any failure unmounts the target, remounts `from`, restarts the consumers,
/// and returns an error. Requires admin, for dry runs too. Dry-run unless
/// `execute`.
#[orca_tool(domain = "smb", verb = "consumer-remount", role = "admin")]
async fn smb_consumer_remount(args: RemountArgs, ctx: &ToolCtx) -> Result<RemountOutput> {
    crate::authz::require_admin(ctx)?;
    consumer_remount(&LiveHost, &args).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::{BTreeMap, HashMap};

    fn entry(device: &str, mp: &str) -> MountEntry {
        MountEntry {
            source: device.into(),
            mountpoint: mp.into(),
            fstype: "cifs".into(),
            options: Vec::new(),
        }
    }

    struct Fake {
        table: RefCell<Vec<MountEntry>>,
        calls: RefCell<Vec<String>>,
        running: HashMap<String, bool>,
        dns: BTreeMap<&'static str, &'static str>,
        secrets: Vec<&'static str>,
        fail_on: Option<&'static str>,
        health: ServerHealth,
    }

    impl Fake {
        fn new(table: Vec<MountEntry>) -> Self {
            Fake {
                table: RefCell::new(table),
                calls: RefCell::new(Vec::new()),
                running: HashMap::from([("113".into(), true), ("114".into(), false)]),
                dns: BTreeMap::from([("willow", "10.0.0.10"), ("maple", "10.0.0.11")]),
                secrets: vec!["smb.media.password"],
                fail_on: None,
                health: ServerHealth::Healthy,
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }

        fn note(&self, s: String) -> Result<()> {
            let fail = self.fail_on.is_some_and(|f| s.starts_with(f));
            self.calls.borrow_mut().push(s.clone());
            if fail {
                bail!("injected failure: {s}");
            }
            Ok(())
        }
    }

    impl Host for Fake {
        async fn run(&self, a: &[String]) -> Result<()> {
            self.note(a.join(" "))
        }

        async fn run_with_password(&self, a: &[String], secret: &str) -> Result<()> {
            self.note(format!("{} [PASSWD={secret}]", a.join(" ")))?;
            self.table.borrow_mut().push(entry(&a[5], &a[6]));
            Ok(())
        }

        async fn query(&self, a: &[String]) -> Result<(bool, String)> {
            let up = self
                .running
                .get(a.last().unwrap())
                .copied()
                .unwrap_or(false);
            Ok((
                true,
                if up {
                    "status: running"
                } else {
                    "status: stopped"
                }
                .into(),
            ))
        }

        async fn drain(&self, mp: &str) -> Result<u32> {
            self.note(format!("drain {mp}"))?;
            let mut t = self.table.borrow_mut();
            let before = t.len();
            t.retain(|m| m.mountpoint != mp);
            Ok((before - t.len()) as u32)
        }

        async fn mounts(&self) -> Result<Vec<MountEntry>> {
            Ok(self.table.borrow().clone())
        }

        async fn probe(&self, _mp: &str) -> ServerHealth {
            self.health
        }

        async fn resolve(&self, host: &str) -> Result<BTreeSet<String>> {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Ok(BTreeSet::from([ip.to_string()]));
            }
            self.dns
                .get(host)
                .map(|a| BTreeSet::from([a.to_string()]))
                .with_context(|| format!("cannot resolve '{host}'; refusing"))
        }

        fn secret_exists(&self, name: &str) -> Result<bool> {
            Ok(self.secrets.contains(&name))
        }
    }

    fn pct(id: &str) -> Consumer {
        Consumer {
            kind: ConsumerKind::Pct,
            id: id.into(),
        }
    }

    fn args(execute: bool) -> RemountArgs {
        RemountArgs {
            mountpoint: "/mnt/media".into(),
            from: "//willow/media".into(),
            to: "//maple/media".into(),
            username: "orca".into(),
            domain: None,
            password_secret: "smb.media.password".into(),
            options: PINNED_CIFS_OPTIONS.into(),
            consumers: vec![pct("113"), pct("114")],
            execute,
        }
    }

    fn on_willow() -> Fake {
        Fake::new(vec![entry("//10.0.0.10/Media", "/mnt/media")])
    }

    const MOUNT_TO: &str =
        "mount -t cifs -o username=orca,vers=3.1.1,soft //maple/media /mnt/media";

    #[test]
    fn sources_parse_and_reject_subpaths_and_commas() {
        let s = SmbSource::parse("//willow/media/").unwrap();
        assert_eq!((s.host.as_str(), s.share.as_str()), ("willow", "media"));
        assert!(SmbSource::parse("willow:/media").is_none());
        assert!(SmbSource::parse("//willow/media/sub").is_none());
        assert!(SmbSource::required("to", "//willow/me,dia").is_err());
    }

    #[test]
    fn options_refuse_credentials() {
        validate_options(PINNED_CIFS_OPTIONS).unwrap();
        for bad in [
            "credentials=/root/c",
            "password=x",
            "Username=x",
            "guest",
            "soft,,hard",
        ] {
            assert!(validate_options(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn identity_cannot_inject_options() {
        let id = |u: &str| Identity {
            username: u.into(),
            domain: None,
            password_secret: "s".into(),
        };
        assert!(id("orca").validate().is_ok());
        assert!(id("orca,uid=0").validate().is_err());
        assert!(id("").validate().is_err());
    }

    #[test]
    fn mount_argv_carries_username_but_never_the_password() {
        let id = Identity {
            username: "orca".into(),
            domain: Some("HOME".into()),
            password_secret: "smb.media.password".into(),
        };
        let a = mount_argv(
            &id,
            "vers=3.1.1",
            &SmbSource::parse("//maple/media").unwrap(),
            "/m",
        );
        assert_eq!(a[4], "username=orca,domain=HOME,vers=3.1.1");
        assert!(!a.iter().any(|x| x.contains("password")));
    }

    #[tokio::test]
    async fn health_requires_the_expected_share() {
        let f = on_willow();
        let probe = |source: &str| ProbeArgs {
            source: source.into(),
            mountpoint: "/mnt/media".into(),
        };
        let ok = server_health(&f, &probe("//willow/media")).await.unwrap();
        assert_eq!(ok.health, ServerHealth::Healthy);
        let err = server_health(&f, &probe("//maple/media"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not //maple/media"), "{err}");
        let err = server_health(&f, &probe("//ghost/media"))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cannot resolve 'ghost'"), "{err}");
    }

    #[tokio::test]
    async fn dry_run_checks_the_secret_and_changes_nothing() {
        let f = on_willow();
        let out = consumer_remount(&f, &args(false)).await.unwrap();
        assert!(out.dry_run);
        assert_eq!(out.was_running, [pct("113")]);
        assert_eq!(
            out.plan[2],
            format!("{MOUNT_TO} (PASSWD from secret smb.media.password)")
        );
        assert!(f.calls().is_empty());
        let mut missing = args(false);
        missing.password_secret = "nope".into();
        let err = consumer_remount(&f, &missing).await.unwrap_err();
        assert!(err.to_string().contains("'nope' does not exist"), "{err}");
    }

    #[tokio::test]
    async fn remount_moves_only_running_consumers() {
        let f = on_willow();
        let out = consumer_remount(&f, &args(true)).await.unwrap();
        assert_eq!(
            f.calls(),
            [
                "pct stop 113".to_string(),
                "drain /mnt/media".into(),
                format!("{MOUNT_TO} [PASSWD=smb.media.password]"),
                "pct start 113".into(),
            ]
        );
        assert_eq!(out.completed.len(), 5);
    }

    #[tokio::test]
    async fn failed_mount_rolls_back_to_the_source_and_errors() {
        let mut f = on_willow();
        f.fail_on = Some(MOUNT_TO);
        let err = consumer_remount(&f, &args(true))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("rolled back"), "{err}");
        let calls = f.calls();
        let tail = &calls[calls.len() - 3..];
        assert_eq!(tail[0], "drain /mnt/media");
        assert!(tail[1].contains("//willow/media /mnt/media"), "{tail:?}");
        assert_eq!(tail[2], "pct start 113");
    }

    #[tokio::test]
    async fn unreadable_target_rolls_back() {
        let mut f = on_willow();
        f.health = ServerHealth::Wedged;
        let err = consumer_remount(&f, &args(true))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.starts_with("verify /mnt/media"), "{err}");
        assert!(f
            .table
            .borrow()
            .iter()
            .any(|m| m.source == "//willow/media"));
    }

    #[tokio::test]
    async fn refuses_drift_same_server_and_unresolvable_hosts() {
        let f = Fake::new(vec![entry("//willow/other", "/mnt/media")]);
        let err = consumer_remount(&f, &args(false)).await.unwrap_err();
        assert!(err.to_string().contains("not '//willow/media'"), "{err}");

        let f = on_willow();
        let mut same = args(false);
        same.to = "//10.0.0.10/media2".into();
        assert!(consumer_remount(&f, &same)
            .await
            .unwrap_err()
            .to_string()
            .contains("same server"));

        let mut ghost = args(false);
        ghost.to = "//ghost/media".into();
        assert!(consumer_remount(&f, &ghost)
            .await
            .unwrap_err()
            .to_string()
            .contains("cannot resolve 'ghost'"));
        assert!(f.calls().is_empty());
    }

    #[tokio::test]
    async fn remount_refuses_non_admin_even_on_dry_run() {
        use crate::authz::testing::{assert_refused, ctx};
        for c in [ctx(None), ctx(Some("user"))] {
            assert_refused(&smb_consumer_remount(args(false), &c).await.unwrap_err());
        }
    }

    #[test]
    fn classify_separates_wedged_from_down() {
        assert_eq!(classify(Health::Ok), ServerHealth::Healthy);
        assert_eq!(classify(Health::Stale), ServerHealth::Wedged);
        assert_eq!(classify(Health::Error), ServerHealth::Down);
    }
}
