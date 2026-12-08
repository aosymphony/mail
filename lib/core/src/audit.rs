//! THE AUDIT AND THE LOG of the relay.
//!
//! - The audit `$AO_DATA/mail/audit.jsonl`: one JSON object per line, each
//!   carrying the SHA-256 link of the line before (`prev`) — the fleet's
//!   journal ([`fndn_prim::journal`], chain `AUDIT`, mode 0600). A line
//!   holds when, who or which client, the action, the message id, the
//!   sender's and the recipients' DOMAINS, counts, the outcome and a
//!   redacted reason — never an address's local part, a subject, a body, a
//!   link or a token.
//! - The log: the same facts as one JSON line on stderr (the unit's
//!   journal), for a reader of `journalctl -u ao-mail`.

use std::path::Path;

use fndn_prim::journal::{Chain, Journal};
use serde_json::Value;

/// The time now (RFC 3339, UTC).
pub fn now() -> String {
    time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// The account a command runs as (`AO_USER`, else the login).
pub fn account() -> String {
    ["AO_USER", "USER", "LOGNAME"].iter().find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty())).unwrap_or_else(|| "unknown".into())
}

/// Appends `object` to the audit at `path`, its `prev` link set under the
/// journal's lock.
pub fn append(path: &Path, object: &Value) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    Journal::open(path, Chain::AUDIT).append_object(&object.to_string()).map(|_| ())
}

/// Whether [`log`] writes: the daemon switches it on (its stderr is the
/// unit's journal); a one-shot command keeps stderr for its messages.
pub static LOG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// One structured log line on stderr (the daemon's).
pub fn log(object: &Value) {
    if !LOG.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let mut o = object.clone();
    if let Some(m) = o.as_object_mut() {
        m.insert("at".into(), Value::String(now()));
        m.insert("family".into(), Value::String("mail".into()));
    }
    eprintln!("{o}");
}

/// The audit's lines, oldest first.
pub fn lines(path: &Path) -> std::io::Result<Vec<Value>> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(t.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Is the audit's chain whole? The number of lines, else the first broken one.
pub fn verify(path: &Path) -> std::io::Result<Result<usize, u64>> {
    if !path.exists() {
        return Ok(Ok(0));
    }
    let v = Journal::open(path, Chain::AUDIT).verify()?;
    Ok(match v.breaks.first() {
        Some(n) => Err(*n),
        None => Ok(v.records as usize),
    })
}
