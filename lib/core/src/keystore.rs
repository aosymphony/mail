//! WHERE THE DKIM KEY IS KEPT: in the estate's secret store (OpenBao,
//! through safe) by default, under the setting mail.dkim.store
//! ([`crate::config::dkim_safe_ref`]); a file
//! under `$AO_DATA/mail/dkim` (0600) only when safe is unavailable — and
//! `aoex mail show status` says so.

use std::io::Write;
use std::process::{Command, Stdio};

use crate::config::{dkim_safe_ref, Delivery, Paths, Settings};
use crate::deliver::key_path;

/// Where a delivery's DKIM key is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStore {
    /// No DKIM signer.
    None,
    /// A reference (the default one, or one given with --dkim-key-ref).
    Safe(String),
    /// The fallback file (safe was unavailable when the key was made).
    File(std::path::PathBuf),
}

impl KeyStore {
    pub fn of(paths: &Paths, d: &Delivery) -> KeyStore {
        if d.dkim.domain.is_empty() {
            KeyStore::None
        } else if !d.dkim.key_ref.is_empty() {
            KeyStore::Safe(d.dkim.key_ref.clone())
        } else {
            KeyStore::File(key_path(paths, &d.dkim.domain, &d.dkim.selector))
        }
    }
    pub fn word(&self) -> &'static str {
        match self {
            KeyStore::None => "none",
            KeyStore::Safe(_) => "safe",
            KeyStore::File(_) => "file",
        }
    }
}

/// safe's binary (AO_SAFE_BIN and the fleet's places).
fn safe_bin() -> Result<std::path::PathBuf, String> {
    let f = fndn_prim::place::Family::new("safe").map_err(|e| e.0)?;
    fndn_prim::place::family_bin(fndn_prim::place::Roots::here(), &f).map_err(|e| e.to_string())
}

/// Stores `value` under `reference` through `aoex-safe set secret` (the value
/// on stdin, never on a command line).
pub fn store(reference: &str, value: &[u8], reason: &str) -> Result<(), String> {
    let bin = safe_bin()?;
    let mut child = Command::new(&bin)
        .args(["set", "secret", "--secret", reference, "--reason", reason])
        .env_remove("AO_OUTPUT")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{}: {e}", bin.display()))?;
    child.stdin.take().ok_or("no stdin")?.write_all(value).map_err(|e| format!("{}: {e}", bin.display()))?;
    let out = child.wait_with_output().map_err(|e| format!("{}: {e}", bin.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        let e = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if e.is_empty() { format!("safe refused to store it (exit {})", out.status.code().unwrap_or(-1)) } else { e })
    }
}

/// Whether `reference` resolves now (the value read and dropped).
pub fn resolves(reference: &str, reason: &str) -> Result<(), String> {
    let r = fndn_prim::secret::SecretRef::parse(reference).map_err(|e| e.to_string())?;
    r.resolve("mail", reason).map(|_| ()).map_err(|e| e.to_string())
}

/// What `set delivery` did with the DKIM key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placed {
    /// It was in safe already.
    InSafe(String),
    /// Generated (or moved from the fallback file) and stored in safe.
    StoredInSafe { reference: String, generated: bool, moved_file: bool },
    /// safe unavailable: kept in the fallback file.
    InFile { path: std::path::PathBuf, generated: bool, why: String },
}

/// Puts the DKIM key of `domain`/`selector` where it belongs: in safe at the
/// default reference; the fallback file only when safe is unavailable.
pub fn place(paths: &Paths, settings: &Settings, domain: &str, selector: &str) -> Result<Placed, String> {
    place_alg(paths, settings, domain, selector, "rsa")
}

/// [`place`] for a key of `algorithm` (rsa | ed25519).
pub fn place_alg(paths: &Paths, settings: &Settings, domain: &str, selector: &str, algorithm: &str) -> Result<Placed, String> {
    let reference = dkim_safe_ref(&settings.dkim_store, domain, selector);
    if resolves(&reference, "DKIM key placement").is_ok() {
        return Ok(Placed::InSafe(reference));
    }
    let file = key_path(paths, domain, selector);
    let (pem, generated) = match std::fs::read(&file) {
        Ok(b) => (b, false),
        Err(_) => (crate::dkim::pem(&crate::dkim::generate_any(algorithm, settings.dkim_key_bits)?).into_bytes(), true),
    };
    crate::dkim::load_any(algorithm, &pem)?;
    match store(&reference, &pem, &format!("the DKIM key ({algorithm}) of {domain} (selector {selector}) for AO's mail relay")).and_then(|_| resolves(&reference, "DKIM key placement")) {
        Ok(()) => {
            let moved_file = !generated;
            if moved_file {
                let _ = std::fs::remove_file(&file);
            }
            Ok(Placed::StoredInSafe { reference, generated, moved_file })
        }
        Err(why) => {
            if generated {
                crate::queue::write_atomic(&file, &pem, 0o600).map_err(|e| format!("{}: {e}", file.display()))?;
            }
            Ok(Placed::InFile { path: file, generated, why })
        }
    }
}
