//! WHERE THE RELAY KEEPS THINGS AND HOW IT DELIVERS.
//!
//! - The estate's paths: `$AO_HOME/config/mail/` (the delivery file
//!   `mail.yaml`, the settings `mail.env`) and `$AO_DATA/mail/` (the queue,
//!   the failed messages, the DKIM keys, the audit).
//! - The settings (cfgs catalogue `mail.*`, env-file `mail.env`, a value in
//!   the process environment wins): where the listener binds, who may
//!   submit, the health address, the expiry, the size limit, the MX port and
//!   resolver (another only for a test), the bounce address, the HELO name.
//! - The delivery file (`aoex mail set delivery` writes it): the mode
//!   (direct | provider), the smarthost, the TLS rule of direct delivery,
//!   the rate per domain, the DKIM signer. A password is never in it: the
//!   smarthost's is named by a `safe://` reference.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The submission port of the local relay (`mail.submit.listen`'s default port).
pub const DEFAULT_PORT: u16 = 2525;
/// The default submission address: the loopback.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:2525";
/// The default health address.
pub const DEFAULT_HEALTH_LISTEN: &str = "127.0.0.1:7474";
/// Who may submit by default: the node itself and the AO node network
/// (the firewall zone aonodes).
pub const DEFAULT_ALLOW: &str = "127.0.0.0/8, ::1/128, 192.168.201.0/24";
/// A message not delivered after this many seconds fails (48 h).
pub const DEFAULT_EXPIRY_SECS: u64 = 172_800;
/// The largest message the listener takes (10 MiB).
pub const DEFAULT_MAX_SIZE: u64 = 10 * 1024 * 1024;
/// Where a failed message's notice goes by default: the AO operators'
/// mailbox (aomation.net has a null MX and receives nothing).
pub const DEFAULT_BOUNCE_TO: &str = "aoops@aomation.de";
/// The domain whose exchanger the outbound port-25 probe connects to.
pub const DEFAULT_PROBE_DOMAIN: &str = "aomation.de";
/// The waits between delivery attempts (seconds); the last repeats.
pub const DEFAULT_RETRY_BACKOFF: [u64; 7] = [60, 300, 900, 1800, 3600, 7200, 14_400];
/// Direct mode's messages per minute to one recipient domain.
pub const DEFAULT_RATE_PER_DOMAIN: u32 = 30;
/// The DKIM selector when none is named.
pub const DEFAULT_DKIM_SELECTOR: &str = "ao1";
/// The size of a generated DKIM key.
pub const DEFAULT_DKIM_KEY_BITS: u32 = 2048;
/// The DMARC policy written for a domain that has none.
pub const DEFAULT_DMARC_POLICY: &str = "quarantine";
/// Where generated DKIM keys are kept in safe.
pub const DEFAULT_DKIM_STORE: &str = "safe://bao/kv/ao/mail/dkim";
/// Where the DKIM key of `domain` and `selector` is kept under `store`
/// (the setting mail.dkim.store).
pub fn dkim_safe_ref(store: &str, domain: &str, selector: &str) -> String {
    format!("{}/{domain}/{selector}#private_key", store.trim_end_matches('/'))
}
/// Recipients of one message.
pub const MAX_RECIPIENTS: usize = 100;

/// The estate's roots as the family uses them.
#[derive(Debug, Clone)]
pub struct Paths {
    pub home: PathBuf,
    pub data: PathBuf,
}

impl Paths {
    pub fn config_dir(&self) -> PathBuf {
        self.home.join("config").join("mail")
    }
    pub fn env_file(&self) -> PathBuf {
        self.config_dir().join("mail.env")
    }
    pub fn data_dir(&self) -> PathBuf {
        self.data.join("mail")
    }
    pub fn queue_dir(&self) -> PathBuf {
        self.data_dir().join("queue")
    }
    pub fn failed_dir(&self) -> PathBuf {
        self.data_dir().join("failed")
    }
    pub fn dkim_dir(&self) -> PathBuf {
        self.data_dir().join("dkim")
    }
    pub fn audit_file(&self) -> PathBuf {
        self.data_dir().join("audit.jsonl")
    }
    /// The daemon's last word on itself (started, the listener, the last
    /// delivery) — what `show status` reads besides the health answer.
    pub fn state_file(&self) -> PathBuf {
        self.data_dir().join("state.json")
    }
    /// The last port-25 probe's result (it runs on demand only).
    pub fn probe_file(&self) -> PathBuf {
        self.data_dir().join("probe-25.json")
    }
    /// The MTA-STS policies fetched, one file per recipient domain.
    pub fn mta_sts_dir(&self) -> PathBuf {
        self.data_dir().join("mta-sts")
    }
    /// The TLS results per day and policy domain (TLS-RPT), and the reports sent.
    pub fn tlsrpt_dir(&self) -> PathBuf {
        self.data_dir().join("tlsrpt")
    }
}

/// The settings, each from the process environment, else `mail.env`, else
/// its default.
#[derive(Debug, Clone)]
pub struct Settings {
    pub config_file: PathBuf,
    pub listen: Vec<String>,
    pub allow: Vec<Net>,
    pub health_listen: Option<String>,
    pub expiry_secs: u64,
    pub max_size: u64,
    pub mx_port: u16,
    pub resolver: Vec<String>,
    /// Where a failed message's notice goes; empty = none (`mail.bounce.to none`).
    pub bounce_to: String,
    /// The domain whose exchanger `show status` connects to on port 25 to
    /// learn whether this node may deliver directly (connect, greeting,
    /// QUIT — no mail).
    pub probe_domain: String,
    /// The waits between attempts in seconds; the last repeats until the expiry.
    pub retry_backoff: Vec<u64>,
    /// Direct mode's TLS rule unless the delivery file names one.
    pub direct_tls: TlsRule,
    /// Direct mode's messages per minute to one recipient domain unless the delivery file names one.
    pub direct_rate_per_domain: u32,
    /// The DKIM selector when `set delivery --dkim-domain` names none.
    pub dkim_selector: String,
    /// The size of a generated DKIM key: 2048, 3072 or 4096 bits.
    pub dkim_key_bits: u32,
    /// Where generated DKIM keys are kept in safe (the domain/selector path and `#private_key` follow).
    pub dkim_store: String,
    /// The DMARC policy `apply dns` writes when a domain has none: none, quarantine or reject.
    pub dmarc_policy: String,
    pub helo: String,
    pub timeout_secs: u64,
    /// More certificate authorities a verified TLS connection trusts (a
    /// smarthost with a private CA); empty = the public roots only.
    pub ca_file: Option<PathBuf>,
    /// MTA-STS (RFC 8461) of the recipient domains looked up and enforced.
    pub mta_sts: bool,
    /// The HTTPS port of an MTA-STS policy host (443; another only for a test).
    pub mta_sts_port: u16,
    /// DANE (RFC 7672): TLSA records of an exchanger whose names the
    /// resolver says are DNSSEC-validated (the AD bit) are enforced.
    pub dane: bool,
    /// TLS-RPT (RFC 8460): the daily report of the TLS sessions to a domain
    /// that publishes `_smtp._tls` with a mailto: address is sent to it.
    pub tlsrpt: bool,
    /// The organisation the TLS reports name.
    pub tlsrpt_org: String,
    /// The first pause (seconds) of a domain that throttles (421, or 4xx
    /// naming a rate); it doubles to an hour while the throttling goes on.
    pub shaping_pause: u64,
    /// Delivery status notifications to the envelope sender (RFC 3464);
    /// the operators' notice (mail.bounce.to) is kept beside them.
    pub dsn_to_sender: bool,
    /// A delay notice to the sender after a message waited this long (seconds).
    pub dsn_delay_after: u64,
    /// The `rua=` address of the DMARC record `apply dns` writes (aggregate
    /// reports); empty = no rua (no mailbox receives them).
    pub dmarc_rua: String,
    /// The `rua=` address of the sender domain's `_smtp._tls` record
    /// (reports about mail to it); empty = no such record.
    pub tlsrpt_rua: String,
}

impl Settings {
    /// The settings of this estate (`env` is the process environment).
    pub fn load(paths: &Paths, env: &dyn Fn(&str) -> Option<String>) -> Result<Settings, String> {
        let file = std::fs::read_to_string(paths.env_file()).unwrap_or_default();
        let get = |k: &str| -> String { env(k).filter(|v| !v.trim().is_empty()).or_else(|| fndn_prim::envfile::value(&file, k).map(str::to_string)).unwrap_or_default().trim().to_string() };
        let config_file = match get("AO_MAIL_CONFIG_FILE") {
            v if v.is_empty() => paths.config_dir().join("mail.yaml"),
            v => PathBuf::from(v),
        };
        let listen: Vec<String> = match get("AO_MAIL_SUBMIT_LISTEN") {
            v if v.is_empty() => vec![DEFAULT_LISTEN.to_string()],
            v => v.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect(),
        };
        for l in &listen {
            l.parse::<std::net::SocketAddr>().map_err(|_| format!("mail.submit.listen {l}: an address is <ip>:<port> (127.0.0.1:2525, 192.168.201.11:2525)"))?;
        }
        let allow_text = match get("AO_MAIL_SUBMIT_ALLOW") {
            v if v.is_empty() => DEFAULT_ALLOW.to_string(),
            v => v,
        };
        let allow = allow_text.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()).map(Net::parse).collect::<Result<Vec<_>, _>>().map_err(|e| format!("mail.submit.allow: {e}"))?;
        let health_listen = match get("AO_MAIL_HEALTH_LISTEN") {
            v if v.is_empty() => Some(DEFAULT_HEALTH_LISTEN.to_string()),
            v if v.eq_ignore_ascii_case("off") => None,
            v => Some(v),
        };
        let num = |k: &str, d: u64, what: &str| -> Result<u64, String> {
            match get(k) {
                v if v.is_empty() => Ok(d),
                v => v.trim_end_matches('s').parse::<u64>().map_err(|_| format!("{what} {v}: a whole number")),
            }
        };
        let expiry_secs = num("AO_MAIL_QUEUE_EXPIRY", DEFAULT_EXPIRY_SECS, "mail.queue.expiry")?;
        let max_size = num("AO_MAIL_QUEUE_MAX_SIZE", DEFAULT_MAX_SIZE, "mail.queue.max-size")?;
        let mx_port = num("AO_MAIL_DIRECT_MX_PORT", 25, "mail.direct.mx-port")? as u16;
        let timeout_secs = num("AO_MAIL_SMTP_TIMEOUT", 60, "mail.smtp.timeout")?.clamp(1, 600);
        let resolver: Vec<String> = get("AO_MAIL_DNS_RESOLVER").split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
        let helo = match get("AO_MAIL_SMTP_HELO") {
            v if v.is_empty() => host_name(),
            v => v,
        };
        let ca_file = Some(get("AO_MAIL_TLS_CA_FILE")).filter(|v| !v.is_empty()).map(PathBuf::from);
        let bounce_to = match get("AO_MAIL_BOUNCE_TO") {
            v if v.is_empty() => DEFAULT_BOUNCE_TO.to_string(),
            v if v.eq_ignore_ascii_case("none") || v.eq_ignore_ascii_case("off") => String::new(),
            v => v,
        };
        let probe_domain = match get("AO_MAIL_DIRECT_PROBE_DOMAIN") {
            v if v.is_empty() => DEFAULT_PROBE_DOMAIN.to_string(),
            v => v.to_ascii_lowercase(),
        };
        let retry_backoff = match get("AO_MAIL_RETRY_BACKOFF") {
            v if v.is_empty() => DEFAULT_RETRY_BACKOFF.to_vec(),
            v => v
                .split([',', ' '])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(|x| x.trim_end_matches('s').parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| format!("mail.retry.backoff {v}: seconds, comma-separated, each above 0 (60,300,900)")))
                .collect::<Result<Vec<_>, _>>()?,
        };
        if retry_backoff.is_empty() {
            return Err("mail.retry.backoff: at least one wait".into());
        }
        let direct_tls = match get("AO_MAIL_DIRECT_TLS") {
            v if v.is_empty() => TlsRule::Opportunistic,
            v => TlsRule::parse(&v).map_err(|e| format!("mail.direct.tls {e}"))?,
        };
        let direct_rate_per_domain = num("AO_MAIL_DIRECT_RATE_PER_DOMAIN", DEFAULT_RATE_PER_DOMAIN as u64, "mail.direct.rate-per-domain")? as u32;
        if direct_rate_per_domain == 0 {
            return Err("mail.direct.rate-per-domain: at least 1".into());
        }
        let dkim_selector = match get("AO_MAIL_DKIM_SELECTOR") {
            v if v.is_empty() => DEFAULT_DKIM_SELECTOR.to_string(),
            v => v,
        };
        let dkim_key_bits = num("AO_MAIL_DKIM_KEY_BITS", DEFAULT_DKIM_KEY_BITS as u64, "mail.dkim.key-bits")? as u32;
        if ![2048, 3072, 4096].contains(&dkim_key_bits) {
            return Err(format!("mail.dkim.key-bits {dkim_key_bits}: 2048, 3072 or 4096"));
        }
        let dkim_store = match get("AO_MAIL_DKIM_STORE") {
            v if v.is_empty() => DEFAULT_DKIM_STORE.to_string(),
            v => v.trim_end_matches('/').to_string(),
        };
        if !dkim_store.starts_with("safe://") {
            return Err(format!("mail.dkim.store {dkim_store}: a safe:// path (safe://bao/kv/ao/mail/dkim)"));
        }
        let dmarc_policy = match get("AO_MAIL_DNS_DMARC_POLICY") {
            v if v.is_empty() => DEFAULT_DMARC_POLICY.to_string(),
            v if ["none", "quarantine", "reject"].contains(&v.as_str()) => v,
            v => return Err(format!("mail.dns.dmarc-policy {v}: none, quarantine or reject")),
        };
        let on_off = |k: &str, d: bool, what: &str| -> Result<bool, String> {
            match get(k).to_ascii_lowercase().as_str() {
                "" => Ok(d),
                "on" | "true" | "yes" => Ok(true),
                "off" | "false" | "no" => Ok(false),
                v => Err(format!("{what} {v}: on or off")),
            }
        };
        let mta_sts = on_off("AO_MAIL_MTA_STS_ENABLED", true, "mail.mta-sts.enabled")?;
        let mta_sts_port = num("AO_MAIL_MTA_STS_PORT", 443, "mail.mta-sts.port")? as u16;
        let dane = on_off("AO_MAIL_DANE_ENABLED", true, "mail.dane.enabled")?;
        let tlsrpt = on_off("AO_MAIL_TLSRPT_ENABLED", true, "mail.tlsrpt.enabled")?;
        let tlsrpt_org = match get("AO_MAIL_TLSRPT_ORG") {
            v if v.is_empty() => helo.clone(),
            v => v,
        };
        let shaping_pause = num("AO_MAIL_SHAPING_PAUSE", 300, "mail.shaping.pause")?.clamp(10, 3600);
        let dsn_to_sender = on_off("AO_MAIL_DSN_TO_SENDER", true, "mail.dsn.to-sender")?;
        let dsn_delay_after = num("AO_MAIL_DSN_DELAY_AFTER", 14_400, "mail.dsn.delay-after")?;
        let rua = |k: &str, what: &str| -> Result<String, String> {
            match get(k) {
                v if v.is_empty() => Ok(String::new()),
                v => {
                    let a = v.trim_start_matches("mailto:");
                    crate::addr::Addr::parse(a).map_err(|e| format!("{what} {v}: {e}"))?;
                    Ok(a.to_string())
                }
            }
        };
        let dmarc_rua = rua("AO_MAIL_DNS_DMARC_RUA", "mail.dns.dmarc-rua")?;
        let tlsrpt_rua = rua("AO_MAIL_DNS_TLSRPT_RUA", "mail.dns.tlsrpt-rua")?;
        Ok(Settings {
            mta_sts,
            mta_sts_port,
            dane,
            tlsrpt,
            tlsrpt_org,
            shaping_pause,
            dsn_to_sender,
            dsn_delay_after,
            dmarc_rua,
            tlsrpt_rua,
            dmarc_policy,
            config_file,
            listen,
            allow,
            health_listen,
            expiry_secs,
            max_size,
            mx_port,
            resolver,
            bounce_to,
            probe_domain,
            retry_backoff,
            direct_tls,
            direct_rate_per_domain,
            dkim_selector,
            dkim_key_bits,
            dkim_store,
            helo,
            timeout_secs,
            ca_file,
        })
    }

    /// The certificates of `ca_file` (PEM), none when it is not set.
    pub fn extra_ca(&self) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
        let Some(p) = &self.ca_file else { return Ok(Vec::new()) };
        let t = std::fs::read_to_string(p).map_err(|e| format!("mail.tls.ca-file {}: {e}", p.display()))?;
        let mut out = Vec::new();
        for block in t.split("-----BEGIN CERTIFICATE-----").skip(1) {
            let b64: String = block.split("-----END CERTIFICATE-----").next().unwrap_or("").split_whitespace().collect();
            use base64::Engine as _;
            let der = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| format!("mail.tls.ca-file {}: a certificate is not base64", p.display()))?;
            out.push(rustls::pki_types::CertificateDer::from(der));
        }
        if out.is_empty() {
            return Err(format!("mail.tls.ca-file {}: no certificate in it", p.display()));
        }
        Ok(out)
    }

    /// May a client at `ip` submit?
    pub fn allows(&self, ip: IpAddr) -> bool {
        self.allow.iter().any(|n| n.contains(ip))
    }

    /// The address a consumer submits to: the first listener, a wildcard
    /// bind (0.0.0.0) as the loopback.
    pub fn submit_addr(&self) -> String {
        let l = self.listen.first().cloned().unwrap_or_else(|| DEFAULT_LISTEN.into());
        match l.parse::<std::net::SocketAddr>() {
            Ok(a) if a.ip().is_unspecified() => format!("127.0.0.1:{}", a.port()),
            _ => l,
        }
    }
}

/// The node's host name (`/etc/hostname`, else `localhost`).
pub fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

/// An address range (`192.168.201.0/24`, `::1/128`, or one address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    pub ip: IpAddr,
    pub bits: u8,
}

impl Net {
    pub fn parse(s: &str) -> Result<Net, String> {
        let (a, b) = s.split_once('/').unwrap_or((s, ""));
        let ip: IpAddr = a.trim().parse().map_err(|_| format!("{s}: an address range is <ip>/<bits> (192.168.201.0/24)"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = if b.is_empty() { max } else { b.trim().parse::<u8>().ok().filter(|n| *n <= max).ok_or_else(|| format!("{s}: the prefix is 0 to {max}"))? };
        Ok(Net { ip, bits })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match (self.ip, ip) {
            (IpAddr::V4(_), IpAddr::V6(v6)) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            _ => ip,
        };
        match (self.ip, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let m = if self.bits == 0 { 0 } else { u32::MAX << (32 - self.bits as u32) };
                u32::from(n) & m == u32::from(a) & m
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let m = if self.bits == 0 { 0 } else { u128::MAX << (128 - self.bits as u32) };
                u128::from(n) & m == u128::from(a) & m
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.ip, self.bits)
    }
}

/// How mail leaves the estate. The default is the provider: direct
/// delivery needs outbound port 25, a reverse name and an SPF record naming
/// the node (`aoex mail show status` says which are missing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Straight to the recipients' mail exchangers.
    Direct,
    /// Through a mail provider's smarthost.
    #[default]
    Provider,
}

impl Mode {
    pub fn word(self) -> &'static str {
        match self {
            Mode::Direct => "direct",
            Mode::Provider => "provider",
        }
    }
}

/// The TLS rule of direct delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TlsRule {
    /// STARTTLS when the exchanger offers it (the mail encrypted, the
    /// certificate not required to verify); plain when it does not.
    #[default]
    Opportunistic,
    /// STARTTLS with a certificate that verifies, or no delivery.
    Required,
}

impl TlsRule {
    pub fn parse(w: &str) -> Result<TlsRule, String> {
        match w.trim() {
            "opportunistic" => Ok(TlsRule::Opportunistic),
            "required" => Ok(TlsRule::Required),
            o => Err(format!("{o}: opportunistic or required")),
        }
    }
    pub fn word(self) -> &'static str {
        match self {
            TlsRule::Opportunistic => "opportunistic",
            TlsRule::Required => "required",
        }
    }
}

/// The smarthost of provider mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Smarthost {
    /// The provider's profile (`mailersend`, `smtp` = any SMTP server).
    #[serde(default)]
    pub name: String,
    pub host: String,
    #[serde(default = "default_submission_port")]
    pub port: u16,
    /// STARTTLS after connecting (true) — a provider is never spoken to in
    /// plain text unless `starttls: false` and the port is 465 (TLS from
    /// the first byte, `ssl`).
    #[serde(default = "yes")]
    pub starttls: bool,
    #[serde(default)]
    pub ssl: bool,
    #[serde(default)]
    pub smtp_user: String,
    /// `safe://…` — resolved at send time, never stored as a value.
    #[serde(default)]
    pub password_ref: String,
    /// Messages per minute through this smarthost (the provider's own
    /// limit; the rest wait for the next minute); 0 = no limit.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rate_per_minute: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}
fn is_false(b: &bool) -> bool {
    !*b
}

impl Smarthost {
    /// The smarthost as a line says it: `host:port`.
    pub fn at(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// The rules a smarthost keeps.
    pub fn check(&self) -> Result<(), String> {
        if self.host.trim().is_empty() {
            return Err("a smarthost's host is empty".into());
        }
        if self.starttls && self.ssl {
            return Err("a smarthost: starttls and ssl exclude each other".into());
        }
        if !self.password_ref.is_empty() && !fndn_prim::secret::is_safe_ref(&self.password_ref) {
            return Err("a smarthost's password is named by a safe:// reference only (safe://<store>/<path>#<key>)".into());
        }
        if !self.password_ref.is_empty() && self.smtp_user.is_empty() {
            return Err("a smarthost: a password without a login (smtp_user)".into());
        }
        Ok(())
    }
}

/// A ROUTE: mail to one recipient domain (`example.org`) — or to every
/// domain below one (`.example.org`) — goes its own way: direct, or
/// through its own smarthost (none named = the delivery's smarthosts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub domain: String,
    pub mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Smarthost>,
}

impl Route {
    /// Does the route take mail to `domain`?
    pub fn takes(&self, domain: &str) -> bool {
        match self.domain.strip_prefix('.') {
            Some(parent) => domain.ends_with(&self.domain) && domain.len() > parent.len(),
            None => domain == self.domain,
        }
    }
}

/// A DKIM key retired by `aoex mail rotate key`: it signs until
/// `switch_at` (the new key's record has had time to spread), its record
/// stays published until `retire_at` (mail signed with it still verifies),
/// then `apply dns` removes the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    /// rsa | ed25519
    pub algorithm: String,
    pub old_selector: String,
    #[serde(default)]
    pub old_key_ref: String,
    /// The old key's TXT value (public), to remove exactly that record.
    pub old_record: String,
    pub new_selector: String,
    pub switch_at: u64,
    pub retire_at: u64,
}

fn default_submission_port() -> u16 {
    587
}
fn yes() -> bool {
    true
}

/// Direct delivery's rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Direct {
    /// The TLS rule; none = the setting mail.direct.tls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsRule>,
    /// Messages per minute to one recipient domain (the rest wait); none =
    /// the setting mail.direct.rate-per-domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_per_domain: Option<u32>,
}

impl Direct {
    /// The TLS rule in force: the delivery file's, else the setting's.
    pub fn tls(&self, s: &Settings) -> TlsRule {
        self.tls.unwrap_or(s.direct_tls)
    }
    /// The rate in force: the delivery file's, else the setting's.
    pub fn rate(&self, s: &Settings) -> u32 {
        self.rate_per_domain.unwrap_or(s.direct_rate_per_domain)
    }
}

/// The DKIM signer of direct delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Dkim {
    /// The signing domain (d=); empty = no signature.
    #[serde(default)]
    pub domain: String,
    /// The selector (s=): the key's record is `<selector>._domainkey.<domain>`.
    #[serde(default)]
    pub selector: String,
    /// The private key (PKCS#8 DER or PEM) by reference; empty = the key
    /// the relay generated under `$AO_DATA/mail/dkim/`.
    #[serde(default)]
    pub key_ref: String,
    /// The Ed25519 signer beside the RSA one (RFC 8463, a second
    /// signature); empty = RSA only.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ed25519_selector: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ed25519_key_ref: String,
    /// Keys being rotated out (`aoex mail rotate key`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rotations: Vec<Rotation>,
}

impl Dkim {
    /// The signers in force at `t`: (algorithm, selector, key reference) —
    /// a rotation's old key until its switch time.
    pub fn signers(&self, t: u64) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        if self.domain.is_empty() {
            return out;
        }
        for (alg, sel, kref) in [("rsa", &self.selector, &self.key_ref), ("ed25519", &self.ed25519_selector, &self.ed25519_key_ref)] {
            if sel.is_empty() {
                continue;
            }
            match self.rotations.iter().find(|r| r.algorithm == alg && r.new_selector == *sel && t < r.switch_at) {
                Some(r) => out.push((alg.to_string(), r.old_selector.clone(), r.old_key_ref.clone())),
                None => out.push((alg.to_string(), sel.clone(), kref.clone())),
            }
        }
        out
    }
}

/// The delivery file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Smarthost>,
    #[serde(default)]
    pub direct: Direct,
    #[serde(default)]
    pub dkim: Dkim,
    /// Further smarthosts, tried in order when the one before does not
    /// answer or answers 4xx for the whole message (failover).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<Smarthost>,
    /// Provider mode: when every smarthost failed for now, deliver directly
    /// (the recipients' exchangers) instead of waiting.
    #[serde(default, skip_serializing_if = "is_false")]
    pub fallback_direct: bool,
    /// Routes per recipient domain (`aoex mail set route`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<Route>,
}

impl Delivery {
    /// The route that takes mail to `domain` (an exact one before a parent's).
    pub fn route_for(&self, domain: &str) -> Option<&Route> {
        self.routes.iter().find(|r| r.domain == domain).or_else(|| self.routes.iter().filter(|r| r.takes(domain)).max_by_key(|r| r.domain.len()))
    }

    /// The smarthosts of provider mode in order: the provider, then the fallbacks.
    pub fn smarthosts(&self) -> Vec<Smarthost> {
        self.provider.iter().cloned().chain(self.fallbacks.iter().cloned()).collect()
    }

    /// The delivery file at `path`; none there = the default (provider mode,
    /// no smarthost yet: nothing leaves until `aoex mail set delivery`).
    pub fn load(path: &Path) -> Result<Delivery, String> {
        match std::fs::read_to_string(path) {
            Ok(t) => {
                let d: Delivery = serde_yaml::from_str(&t).map_err(|e| format!("{}: {e}", path.display()))?;
                d.check()?;
                Ok(d)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Delivery::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Is the file there?
    pub fn exists(path: &Path) -> bool {
        path.is_file()
    }

    /// The rules a delivery file keeps.
    pub fn check(&self) -> Result<(), String> {
        if self.mode == Mode::Provider {
            let p = self.provider.as_ref().ok_or("mode provider names a provider: host, port, starttls, smtp_user, password_ref")?;
            if p.host.trim().is_empty() {
                return Err("mode provider: the provider's host is empty".into());
            }
            if p.starttls && p.ssl {
                return Err("the provider: starttls and ssl exclude each other".into());
            }
            if !p.password_ref.is_empty() && !fndn_prim::secret::is_safe_ref(&p.password_ref) {
                return Err("the provider's password is named by a safe:// reference only (safe://<store>/<path>#<key>)".into());
            }
            if !p.password_ref.is_empty() && p.smtp_user.is_empty() {
                return Err("the provider: a password without a login (smtp_user)".into());
            }
        }
        for f in &self.fallbacks {
            f.check()?;
        }
        for r in &self.routes {
            crate::addr::check_domain(r.domain.trim_start_matches('.')).map_err(|e| format!("route {}: {e}", r.domain))?;
            if let Some(p) = &r.provider {
                p.check().map_err(|e| format!("route {}: {e}", r.domain))?;
            }
            if r.mode == Mode::Provider && r.provider.is_none() && self.provider.is_none() {
                return Err(format!("route {}: provider mode without a smarthost of its own needs the delivery's provider", r.domain));
            }
        }
        let sel_ok = |s: &str| s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
        if !self.dkim.ed25519_selector.is_empty() {
            if self.dkim.domain.is_empty() {
                return Err("an Ed25519 DKIM selector needs the DKIM domain".into());
            }
            if !sel_ok(&self.dkim.ed25519_selector) || self.dkim.ed25519_selector == self.dkim.selector {
                return Err("the Ed25519 selector is letters, digits, hyphens and dots, and not the RSA selector".into());
            }
        }
        if self.direct.rate_per_domain == Some(0) {
            return Err("direct.rate_per_domain is at least 1".into());
        }
        if self.dkim.domain.is_empty() != self.dkim.selector.is_empty() {
            return Err("DKIM names both a domain and a selector, or neither".into());
        }
        if !self.dkim.domain.is_empty() {
            crate::addr::check_domain(&self.dkim.domain)?;
            if !self.dkim.selector.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
                return Err("a DKIM selector is letters, digits, hyphens and dots".into());
            }
        }
        Ok(())
    }

    /// Writes the file (0640, through a temporary file and a rename).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.check()?;
        let text = format!(
            "# The delivery of AO's local mail relay (family mail) — written by\n# `aoex mail set delivery`; `aoex mail show delivery` shows it.\n# A password is never here: the provider's is a safe:// reference.\n{}",
            serde_yaml::to_string(self).map_err(|e| e.to_string())?
        );
        crate::queue::write_atomic(path, text.as_bytes(), 0o640).map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// The known provider profiles: name → (host, port, starttls, the SPF
/// mechanism its senders need).
pub const PROVIDERS: &[(&str, &str, u16, bool, &str)] = &[("mailersend", "smtp.mailersend.net", 587, true, "include:_spf.mailersend.net")];

/// A profile by name.
pub fn profile(name: &str) -> Option<(&'static str, u16, bool, &'static str)> {
    PROVIDERS.iter().find(|p| p.0 == name).map(|p| (p.1, p.2, p.3, p.4))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_ranges_hold_what_they_say() {
        let n = Net::parse("192.168.201.0/24").unwrap();
        assert!(n.contains("192.168.201.13".parse().unwrap()));
        assert!(!n.contains("192.168.202.1".parse().unwrap()));
        assert!(n.contains("::ffff:192.168.201.9".parse().unwrap()));
        assert!(Net::parse("::1/128").unwrap().contains("::1".parse().unwrap()));
        assert!(Net::parse("10.0.0.1").unwrap().contains("10.0.0.1".parse().unwrap()));
        assert!(Net::parse("10.0.0.0/33").is_err());
        assert!(Net::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn settings_default_to_the_loopback_and_the_node_network() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths { home: d.path().join("h"), data: d.path().join("d") };
        let s = Settings::load(&p, &|_| None).unwrap();
        assert_eq!(s.listen, vec!["127.0.0.1:2525"]);
        assert!(s.allows("127.0.0.1".parse().unwrap()) && s.allows("192.168.201.12".parse().unwrap()));
        assert!(!s.allows("203.0.113.5".parse().unwrap()));
        assert_eq!(s.mx_port, 25);
        std::fs::create_dir_all(p.config_dir()).unwrap();
        std::fs::write(p.env_file(), "AO_MAIL_SUBMIT_LISTEN=0.0.0.0:2600\nAO_MAIL_SUBMIT_ALLOW=10.1.0.0/16\n").unwrap();
        let s = Settings::load(&p, &|_| None).unwrap();
        assert_eq!(s.submit_addr(), "127.0.0.1:2600");
        assert!(!s.allows("127.0.0.1".parse().unwrap()));
        assert!(Settings::load(&p, &|k| (k == "AO_MAIL_SUBMIT_LISTEN").then(|| "nonsense".into())).is_err());
    }

    #[test]
    fn a_provider_password_is_a_safe_reference_only() {
        let mut d = Delivery {
            mode: Mode::Provider,
            provider: Some(Smarthost { name: "smtp".into(), host: "smtp.example.org".into(), port: 587, starttls: true, ssl: false, smtp_user: "u".into(), password_ref: "hunter2".into(), ..Default::default() }),
            ..Default::default()
        };
        assert!(d.check().unwrap_err().contains("safe://"));
        d.provider.as_mut().unwrap().password_ref = "file:/x".into();
        assert!(d.check().is_err());
        d.provider.as_mut().unwrap().password_ref = "safe://bao/kv/ao/mail/x#password".into();
        d.check().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("mail.yaml");
        d.save(&f).unwrap();
        assert_eq!(Delivery::load(&f).unwrap(), d);
        assert_eq!(Delivery::load(&dir.path().join("none.yaml")).unwrap().mode, Mode::Provider);
    }

    #[test]
    fn bounces_go_to_the_operators_unless_none() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths { home: d.path().into(), data: d.path().into() };
        assert_eq!(Settings::load(&p, &|_| None).unwrap().bounce_to, DEFAULT_BOUNCE_TO);
        assert_eq!(Settings::load(&p, &|k| (k == "AO_MAIL_BOUNCE_TO").then(|| "none".into())).unwrap().bounce_to, "");
        assert_eq!(Settings::load(&p, &|k| (k == "AO_MAIL_BOUNCE_TO").then(|| "ops@example.org".into())).unwrap().bounce_to, "ops@example.org");
        assert_eq!(Settings::load(&p, &|_| None).unwrap().probe_domain, DEFAULT_PROBE_DOMAIN);
        assert_eq!(dkim_safe_ref(DEFAULT_DKIM_STORE, "example.org", "ao1"), "safe://bao/kv/ao/mail/dkim/example.org/ao1#private_key");
        let s = Settings::load(&p, &|_| None).unwrap();
        assert_eq!(
            (s.retry_backoff.clone(), s.direct_tls, s.direct_rate_per_domain, s.dkim_selector.as_str(), s.dkim_key_bits),
            (DEFAULT_RETRY_BACKOFF.to_vec(), TlsRule::Opportunistic, 30, "ao1", 2048)
        );
        let set = |k: &'static str, v: &'static str| Settings::load(&p, &move |x| (x == k).then(|| v.to_string()));
        assert_eq!(set("AO_MAIL_RETRY_BACKOFF", "30, 120").unwrap().retry_backoff, vec![30, 120]);
        assert!(set("AO_MAIL_RETRY_BACKOFF", "30,soon").is_err());
        assert_eq!(set("AO_MAIL_DIRECT_TLS", "required").unwrap().direct_tls, TlsRule::Required);
        assert!(set("AO_MAIL_DIRECT_TLS", "maybe").is_err());
        assert_eq!(set("AO_MAIL_DIRECT_RATE_PER_DOMAIN", "5").unwrap().direct_rate_per_domain, 5);
        assert!(set("AO_MAIL_DIRECT_RATE_PER_DOMAIN", "0").is_err());
        assert_eq!(set("AO_MAIL_DKIM_SELECTOR", "ao2").unwrap().dkim_selector, "ao2");
        assert_eq!(set("AO_MAIL_DKIM_KEY_BITS", "4096").unwrap().dkim_key_bits, 4096);
        assert!(set("AO_MAIL_DKIM_KEY_BITS", "1024").is_err());
        assert!(set("AO_MAIL_DKIM_STORE", "/tmp/keys").is_err());
        assert_eq!(s.dmarc_policy, "quarantine");
        assert_eq!(set("AO_MAIL_DNS_DMARC_POLICY", "reject").unwrap().dmarc_policy, "reject");
        assert!(set("AO_MAIL_DNS_DMARC_POLICY", "strict").is_err());
        assert_eq!(dkim_safe_ref(&set("AO_MAIL_DKIM_STORE", "safe://bao/kv/x/").unwrap().dkim_store, "d", "s"), "safe://bao/kv/x/d/s#private_key");
        // the delivery file's own rules win; none = the settings'
        let d = Direct { tls: Some(TlsRule::Required), rate_per_domain: Some(2) };
        assert_eq!((d.tls(&s), d.rate(&s)), (TlsRule::Required, 2));
        assert_eq!((Direct::default().tls(&s), Direct::default().rate(&s)), (TlsRule::Opportunistic, 30));
    }
}
