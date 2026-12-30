//! THE QUEUE ON DISK: every message the relay took is a pair of files in
//! `$AO_DATA/mail/queue/` — `<id>.eml` (the message as submitted, a
//! `Received:` line in front) and `<id>.json` (its envelope and state) —
//! each written through a temporary file, synced and renamed, so a message
//! the listener said `250` to survives a crash or a restart.
//!
//! States: `queued` (not tried yet) · `deferred` (tried, a temporary
//! failure, the next attempt at `next_attempt`) · `failed` (a permanent
//! refusal or the expiry: moved to `$AO_DATA/mail/failed/`). A delivered
//! message leaves the queue; the audit has its line.
//!
//! The backoff between attempts: the setting mail.retry.backoff (1 min,
//! 5 min, 15 min, 30 min, 1 h, 2 h, then every 4 h by default) until the
//! expiry.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The seconds before attempt `n + 1` after `n` failed attempts, from
/// `steps` (the setting mail.retry.backoff; the last repeats).
pub fn backoff(steps: &[u64], attempts: u32) -> u64 {
    match steps.len() {
        0 => crate::config::DEFAULT_RETRY_BACKOFF[0],
        n => steps[(attempts.saturating_sub(1) as usize).min(n - 1)],
    }
}

/// Seconds since the epoch.
pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A message's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Queued,
    Deferred,
    Failed,
}

impl State {
    pub fn word(self) -> &'static str {
        match self {
            State::Queued => "queued",
            State::Deferred => "deferred",
            State::Failed => "failed",
        }
    }
}

/// A recipient's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RcptState {
    Pending,
    Sent,
    Failed,
}

/// One recipient of a queued message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rcpt {
    pub addr: String,
    pub state: RcptState,
    /// The last answer about it (redacted: no address, no link).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// DSN NOTIFY (RFC 3461): `never`, or of `success`, `failure`,
    /// `delay` comma-separated; empty = failure and delay (the default).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notify: String,
    /// DSN ORCPT: the original recipient (`rfc822;addr`), as given.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub orcpt: String,
}

impl Rcpt {
    /// A pending recipient with no DSN parameters.
    pub fn new(addr: &str) -> Rcpt {
        Rcpt { addr: addr.to_string(), state: RcptState::Pending, error: String::new(), notify: String::new(), orcpt: String::new() }
    }

    /// Does the sender want a notice of `what` (success, failure, delay)?
    pub fn wants(&self, what: &str) -> bool {
        if self.notify.is_empty() {
            return what != "success";
        }
        self.notify.split(',').any(|w| w.trim().eq_ignore_ascii_case(what))
    }
}

/// What a submission said beside the addresses: the DSN parameters of
/// MAIL FROM, SMTPUTF8, REQUIRETLS — and the `TLS-Required: No` header.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// DSN ENVID (xtext as given).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub envid: String,
    /// DSN RET: `full` or `hdrs`; empty = headers only.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ret: String,
    /// The message needs SMTPUTF8 (RFC 6531): a UTF-8 address or header.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub smtputf8: bool,
    /// REQUIRETLS (RFC 8689): every hop TLS with a verified certificate
    /// and the next hop offering REQUIRETLS, or the message fails.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_tls: bool,
    /// `TLS-Required: No` (RFC 8689 §5): MTA-STS and DANE not enforced.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_optional: bool,
}

/// A queued message's envelope and state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queued {
    pub id: String,
    /// The envelope sender; empty = the null sender (a bounce notice).
    pub from: String,
    pub rcpts: Vec<Rcpt>,
    /// When the relay took it (seconds since the epoch).
    pub received: u64,
    pub size: u64,
    /// Who submitted it: the client's address, or `cli` (a test message).
    pub client: String,
    pub attempts: u32,
    pub next_attempt: u64,
    pub state: State,
    /// The last failure (redacted).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_at: Option<u64>,
    /// DSN, SMTPUTF8, REQUIRETLS as the submission said.
    #[serde(default, flatten)]
    pub envelope: Envelope,
    /// A delay notice went to the sender already.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delay_notified: bool,
}

impl Queued {
    /// The recipients still to deliver to.
    pub fn pending(&self) -> Vec<&Rcpt> {
        self.rcpts.iter().filter(|r| r.state == RcptState::Pending).collect()
    }

    /// The recipients' domains, sorted, each once — what the audit and the
    /// queue table show of the recipients.
    pub fn domains(&self) -> Vec<String> {
        let mut d: Vec<String> = self.rcpts.iter().filter_map(|r| crate::addr::Addr::parse(&r.addr).ok().map(|a| a.domain)).collect();
        d.sort();
        d.dedup();
        d
    }

    /// The sender's domain (`<>` for the null sender).
    pub fn from_domain(&self) -> String {
        crate::addr::Addr::parse(&self.from).map(|a| a.domain).unwrap_or_else(|_| "<>".into())
    }
}

/// Writes `bytes` to `path` through a temporary file in the same
/// directory: synced, renamed, mode `mode`.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if !dir.is_dir() {
        // a private file's directory is private too (the queue, the keys)
        std::fs::DirBuilder::new().recursive(true).mode(if mode & 0o077 == 0 { 0o700 } else { 0o750 }).create(dir)?;
    }
    let tmp = dir.join(format!(".{}.{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("f"), std::process::id()));
    {
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path)?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// A new message id: the time (UTC, to the second) and 8 random hex digits.
pub fn new_id() -> String {
    let mut r = [0u8; 4];
    let _ = aws_lc_rs::rand::fill(&mut r);
    let t = time::OffsetDateTime::now_utc();
    let f = time::macros::format_description!("[year][month][day][hour][minute][second]");
    format!("{}-{}", t.format(&f).unwrap_or_default(), r.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Is `id` a message id (nothing a path could be built from)?
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// The queue's two directories.
#[derive(Debug, Clone)]
pub struct Store {
    pub queue: PathBuf,
    pub failed: PathBuf,
}

impl Store {
    pub fn new(paths: &crate::config::Paths) -> Store {
        Store { queue: paths.queue_dir(), failed: paths.failed_dir() }
    }

    fn dir_of(&self, q: &Queued) -> &Path {
        if q.state == State::Failed {
            &self.failed
        } else {
            &self.queue
        }
    }

    /// Takes a message: the body first, then the envelope (the envelope's
    /// rename is the moment the message is queued).
    pub fn enqueue(&self, from: &str, rcpts: &[String], data: &[u8], client: &str) -> std::io::Result<Queued> {
        let r: Vec<Rcpt> = rcpts.iter().map(|a| Rcpt::new(a)).collect();
        self.enqueue_with(from, r, data, client, Envelope::default())
    }

    /// [`Store::enqueue`] with each recipient's DSN parameters and the envelope's.
    pub fn enqueue_with(&self, from: &str, rcpts: Vec<Rcpt>, data: &[u8], client: &str, envelope: Envelope) -> std::io::Result<Queued> {
        self.enqueue_from(from, rcpts, data, client, envelope, 0)
    }

    /// [`Store::enqueue`], not due before `at`: the caller sends it itself, and a relay that runs beside it must not.
    pub fn enqueue_held(&self, from: &str, rcpts: &[String], data: &[u8], client: &str, at: u64) -> std::io::Result<Queued> {
        self.enqueue_from(from, rcpts.iter().map(|a| Rcpt::new(a)).collect(), data, client, Envelope::default(), at)
    }

    fn enqueue_from(&self, from: &str, rcpts: Vec<Rcpt>, data: &[u8], client: &str, envelope: Envelope, next_attempt: u64) -> std::io::Result<Queued> {
        let id = new_id();
        let q = Queued {
            id: id.clone(),
            from: from.to_string(),
            rcpts,
            received: now(),
            size: data.len() as u64,
            client: client.to_string(),
            attempts: 0,
            next_attempt,
            state: State::Queued,
            last_error: String::new(),
            failed_at: None,
            envelope,
            delay_notified: false,
        };
        write_atomic(&self.queue.join(format!("{id}.eml")), data, 0o600)?;
        self.save(&q)?;
        Ok(q)
    }

    /// Writes a message's envelope where its state says.
    pub fn save(&self, q: &Queued) -> std::io::Result<()> {
        let json = serde_json::to_vec_pretty(q).map_err(std::io::Error::other)?;
        write_atomic(&self.dir_of(q).join(format!("{}.json", q.id)), &json, 0o600)
    }

    /// Every message, the queue's and the failed ones, oldest first.
    pub fn list(&self) -> std::io::Result<Vec<Queued>> {
        self.scan().map(|(q, _)| q)
    }

    /// [`Store::list`], and the envelopes that do not read, each with its reason: their mail lies there and nobody
    /// delivers it.
    pub fn scan(&self) -> std::io::Result<(Vec<Queued>, Vec<(PathBuf, String)>)> {
        let mut out = Vec::new();
        let mut bad = Vec::new();
        for dir in [&self.queue, &self.failed] {
            let rd = match std::fs::read_dir(dir) {
                Ok(r) => r,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().and_then(|x| x.to_str()) != Some("json") || p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.')) {
                    continue;
                }
                match std::fs::read(&p).and_then(|t| serde_json::from_slice::<Queued>(&t).map_err(std::io::Error::other)) {
                    Ok(q) => out.push(q),
                    // (delivered or dropped since the directory was read)
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => bad.push((p, e.to_string())),
                }
            }
        }
        out.sort_by(|a, b| (a.received, &a.id).cmp(&(b.received, &b.id)));
        bad.sort();
        Ok((out, bad))
    }

    /// One message by id.
    pub fn load(&self, id: &str) -> std::io::Result<Option<Queued>> {
        if !valid_id(id) {
            return Ok(None);
        }
        for dir in [&self.queue, &self.failed] {
            match std::fs::read(dir.join(format!("{id}.json"))) {
                Ok(t) => return serde_json::from_slice(&t).map(Some).map_err(std::io::Error::other),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    /// A message's body.
    pub fn body(&self, q: &Queued) -> std::io::Result<Vec<u8>> {
        std::fs::read(self.dir_of(q).join(format!("{}.eml", q.id)))
    }

    /// Moves a message to the failed directory with its reason.
    pub fn fail(&self, q: &mut Queued, reason: &str) -> std::io::Result<()> {
        let from_eml = self.queue.join(format!("{}.eml", q.id));
        q.state = State::Failed;
        q.last_error = reason.to_string();
        q.failed_at = Some(now());
        std::fs::create_dir_all(&self.failed)?;
        if from_eml.exists() {
            std::fs::rename(&from_eml, self.failed.join(format!("{}.eml", q.id)))?;
        }
        self.save(q)?;
        let _ = std::fs::remove_file(self.queue.join(format!("{}.json", q.id)));
        Ok(())
    }

    /// Removes a message from wherever it is (delivered, or dropped).
    pub fn remove(&self, id: &str) -> std::io::Result<bool> {
        if !valid_id(id) {
            return Ok(false);
        }
        let mut any = false;
        for dir in [&self.queue, &self.failed] {
            for ext in ["json", "eml"] {
                match std::fs::remove_file(dir.join(format!("{id}.{ext}"))) {
                    Ok(()) => any = true,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(any)
    }

    /// Puts a deferred or failed message back to be tried now; its expiry
    /// counts from now again for a failed one.
    pub fn retry(&self, q: &mut Queued) -> std::io::Result<()> {
        let was_failed = q.state == State::Failed;
        if was_failed {
            let eml = self.failed.join(format!("{}.eml", q.id));
            std::fs::create_dir_all(&self.queue)?;
            if eml.exists() {
                std::fs::rename(&eml, self.queue.join(format!("{}.eml", q.id)))?;
            }
            for r in q.rcpts.iter_mut().filter(|r| r.state == RcptState::Failed) {
                r.state = RcptState::Pending;
            }
            q.received = now();
            q.failed_at = None;
        }
        q.state = if q.attempts == 0 { State::Queued } else { State::Deferred };
        q.next_attempt = 0;
        self.save(q)?;
        if was_failed {
            let _ = std::fs::remove_file(self.failed.join(format!("{}.json", q.id)));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store { queue: d.path().join("queue"), failed: d.path().join("failed") };
        (d, s)
    }

    #[test]
    fn the_backoff_grows_and_stops_at_four_hours() {
        let d = crate::config::DEFAULT_RETRY_BACKOFF;
        assert_eq!((1..=9).map(|n| backoff(&d, n)).collect::<Vec<_>>(), vec![60, 300, 900, 1800, 3600, 7200, 14_400, 14_400, 14_400]);
        assert_eq!((1..=3).map(|n| backoff(&[10, 20], n)).collect::<Vec<_>>(), vec![10, 20, 20]);
    }

    #[test]
    fn a_queued_message_survives_as_two_private_files_and_moves_through_its_states() {
        let (_d, s) = store();
        let q = s.enqueue("noreply@example.org", &["a@example.net".into(), "b@example.com".into()], b"Subject: x\r\n\r\nhi\r\n", "127.0.0.1").unwrap();
        assert!(valid_id(&q.id) && q.id.len() == 23, "{}", q.id);
        let mode = std::fs::metadata(s.queue.join(format!("{}.eml", q.id))).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(s.list().unwrap(), vec![q.clone()]);
        assert_eq!(q.domains(), vec!["example.com", "example.net"]);
        let mut q = s.load(&q.id).unwrap().unwrap();
        s.fail(&mut q, "550 no such user").unwrap();
        assert!(s.failed.join(format!("{}.eml", q.id)).exists() && !s.queue.join(format!("{}.json", q.id)).exists());
        assert_eq!(s.load(&q.id).unwrap().unwrap().state, State::Failed);
        s.retry(&mut q).unwrap();
        let back = s.load(&q.id).unwrap().unwrap();
        assert_eq!(back.state, State::Queued);
        assert_eq!(s.body(&back).unwrap(), b"Subject: x\r\n\r\nhi\r\n");
        assert!(s.remove(&q.id).unwrap());
        assert!(s.list().unwrap().is_empty());
        assert!(!s.remove("../etc/passwd").unwrap() && s.load("../x").unwrap().is_none());
    }
}
