//! MTA-STS (RFC 8461) of the recipient domains: whether a domain publishes
//! a policy (`_mta-sts.<domain>` TXT `v=STSv1; id=…`), the policy itself
//! fetched over HTTPS with a verified certificate
//! (`https://mta-sts.<domain>/.well-known/mta-sts.txt`), and what it asks:
//!
//! - `enforce` — only an exchanger matching a `mx:` pattern, STARTTLS with
//!   a certificate that verifies for its name, or the mail waits;
//! - `testing` — delivered as without a policy, the failures reported
//!   (TLS-RPT, [`crate::tlsrpt`]);
//! - `none` — no policy.
//!
//! The policy is cached under `$AO_DATA/mail/mta-sts/<domain>.json` for its
//! `max_age`: a TXT record whose `id` differs, or a cache past its age,
//! fetches it again; a fetch that fails keeps a cached policy in force
//! (a removed TXT record does not switch an unexpired policy off — the
//! downgrade the RFC guards against).

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::{Paths, Settings};
use crate::dns::Resolver;

/// The longest `max_age` honoured (one year, RFC 8461 §3.2).
pub const MAX_AGE_LIMIT: u64 = 31_557_600;

/// A policy as fetched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    /// enforce | testing | none
    pub mode: String,
    pub mx: Vec<String>,
    pub max_age: u64,
    pub fetched: u64,
}

impl Policy {
    /// Does exchanger `host` match a `mx:` pattern (`*.example.net` = one label more)?
    pub fn allows(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        self.mx.iter().any(|p| {
            let p = p.trim_end_matches('.').to_ascii_lowercase();
            match p.strip_prefix("*.") {
                Some(base) => h.split_once('.').is_some_and(|(l, rest)| !l.is_empty() && rest == base),
                None => h == p,
            }
        })
    }

    pub fn expired(&self, t: u64) -> bool {
        t >= self.fetched.saturating_add(self.max_age)
    }

    /// The policy as TLS-RPT's `policy-string` lists it.
    pub fn lines(&self) -> Vec<String> {
        let mut v = vec!["version: STSv1".to_string(), format!("mode: {}", self.mode)];
        v.extend(self.mx.iter().map(|m| format!("mx: {m}")));
        v.push(format!("max_age: {}", self.max_age));
        v
    }
}

/// Parses a policy body (`key: value` lines).
pub fn parse(body: &str, id: &str, t: u64) -> Result<Policy, String> {
    let (mut version, mut mode, mut mx, mut max_age) = (String::new(), String::new(), Vec::new(), None);
    for line in body.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim().to_string();
        match k.trim() {
            "version" => version = v,
            "mode" => mode = v,
            "mx" => mx.push(v),
            "max_age" => max_age = v.parse::<u64>().ok(),
            _ => {}
        }
    }
    if version != "STSv1" {
        return Err("the policy's version is not STSv1".into());
    }
    if !["enforce", "testing", "none"].contains(&mode.as_str()) {
        return Err(format!("the policy's mode {mode:?} is not enforce, testing or none"));
    }
    if mode != "none" && mx.is_empty() {
        return Err("the policy names no mx".into());
    }
    let max_age = max_age.ok_or("the policy has no max_age")?.min(MAX_AGE_LIMIT);
    Ok(Policy { id: id.to_string(), mode, mx, max_age, fetched: t })
}

/// The `id` of `_mta-sts.<domain>`'s TXT record (`None` = no policy published).
pub fn published_id(r: &Resolver, domain: &str) -> Result<Option<String>, String> {
    let txt = r.txt(&format!("_mta-sts.{domain}"))?;
    let rec: Vec<&String> = txt.iter().filter(|t| t.trim_start().starts_with("v=STSv1")).collect();
    if rec.len() != 1 {
        return Ok(None);
    }
    Ok(rec[0].split(';').filter_map(|p| p.trim().strip_prefix("id=")).map(|s| s.trim().to_string()).find(|s| !s.is_empty()))
}

/// A plain HTTPS GET (HTTP/1.1, one request, no redirect): the status and body.
pub fn https_get(r: &Resolver, host: &str, port: u16, path: &str, extra_ca: &[rustls::pki_types::CertificateDer<'static>], timeout: Duration) -> Result<(u16, String, String), String> {
    let addrs = r.addresses(host, port);
    let tcp = crate::smtp_client::connect(&addrs, timeout).map_err(|f| f.why)?;
    let provider = fndn_tls::provider();
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    for c in extra_ca {
        roots.add(c.clone()).map_err(|e| format!("a trusted CA: {e}"))?;
    }
    let cfg = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_err(|e| e.to_string())?.with_root_certificates(roots).with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ao-mail\r\nAccept: text/plain\r\nConnection: close\r\n\r\n").as_bytes()).map_err(|e| format!("https://{host}{path}: {e}"))?;
    let mut buf = Vec::new();
    let _ = std::io::Read::by_ref(&mut s).take(64 * 1024 + 8192).read_to_end(&mut buf).map_err(|e| format!("https://{host}{path}: {e}"));
    if buf.is_empty() {
        return Err(format!("https://{host}{path}: no answer (the certificate refused, or the connection closed)"));
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").ok_or("no HTTP answer")?;
    let code = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let ctype = head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-type")).map(|(_, v)| v.trim().to_ascii_lowercase())).unwrap_or_default();
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { dechunk(body) } else { body.to_string() };
    Ok((code, ctype, body))
}

/// A plain HTTPS POST of `body` (one request, verified certificate): the status.
#[allow(clippy::too_many_arguments)]
pub fn https_post(r: &Resolver, host: &str, port: u16, path: &str, ctype: &str, body: &[u8], extra_ca: &[rustls::pki_types::CertificateDer<'static>], timeout: Duration) -> Result<u16, String> {
    let addrs = r.addresses(host, port);
    let tcp = crate::smtp_client::connect(&addrs, timeout).map_err(|f| f.why)?;
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    for c in extra_ca {
        roots.add(c.clone()).map_err(|e| format!("a trusted CA: {e}"))?;
    }
    let cfg = rustls::ClientConfig::builder_with_provider(fndn_tls::provider()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?.with_root_certificates(roots).with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    let mut req = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ao-mail\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
    req.extend_from_slice(body);
    s.write_all(&req).map_err(|e| format!("https://{host}{path}: {e}"))?;
    let mut buf = Vec::new();
    let _ = std::io::Read::by_ref(&mut s).take(16 * 1024).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    text.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or_else(|| format!("https://{host}{path}: no HTTP answer"))
}

fn dechunk(b: &str) -> String {
    let mut out = String::new();
    let mut rest = b;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if n == 0 || after.len() < n {
            break;
        }
        out.push_str(&after[..n]);
        rest = after[n..].trim_start_matches("\r\n");
    }
    out
}

fn cache_file(paths: &Paths, domain: &str) -> std::path::PathBuf {
    paths.mta_sts_dir().join(format!("{domain}.json"))
}

/// The cached policy of `domain`, expired or not.
pub fn cached(paths: &Paths, domain: &str) -> Option<Policy> {
    std::fs::read(cache_file(paths, domain)).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

/// The policy in force for `domain` now (`None` = no policy, or mode none):
/// the cache, refreshed when the TXT id differs or the cache is past its age.
pub fn policy(paths: &Paths, s: &Settings, r: &Resolver, domain: &str, t: u64) -> Option<Policy> {
    let cache = cached(paths, domain).filter(|p| !p.expired(t));
    let id = published_id(r, domain).ok().flatten();
    let fresh = match (&id, &cache) {
        (None, _) => None,
        (Some(i), Some(c)) if &c.id == i => None,
        (Some(i), _) => {
            let ca = s.extra_ca().unwrap_or_default();
            let host = format!("mta-sts.{domain}");
            match https_get(r, &host, s.mta_sts_port, "/.well-known/mta-sts.txt", &ca, Duration::from_secs(s.timeout_secs.min(20))) {
                Ok((200, ct, body)) if ct.starts_with("text/plain") => parse(&body, i, t).ok(),
                _ => None,
            }
        }
    };
    if let Some(p) = &fresh {
        let _ = crate::queue::write_atomic(&cache_file(paths, domain), &serde_json::to_vec_pretty(p).unwrap_or_default(), 0o640);
    }
    fresh.or(cache).filter(|p| p.mode != "none")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policies_parse_and_mx_patterns_match_one_label() {
        let p = parse("version: STSv1\r\nmode: enforce\r\nmx: mail.example.net\r\nmx: *.example.org\r\nmax_age: 604800\r\n", "20261223", 1000).unwrap();
        assert_eq!((p.mode.as_str(), p.max_age), ("enforce", 604_800));
        assert!(p.allows("mail.example.net") && p.allows("MX1.example.org.") && !p.allows("a.b.example.org") && !p.allows("example.org") && !p.allows("evil.example.net"));
        assert!(!p.expired(1000 + 604_799) && p.expired(1000 + 604_800));
        assert!(parse("version: STSv2\nmode: enforce\nmx: a\nmax_age: 1", "x", 0).is_err());
        assert!(parse("version: STSv1\nmode: enforce\nmax_age: 1", "x", 0).is_err());
        assert!(parse("version: STSv1\nmode: sometimes\nmx: a\nmax_age: 1", "x", 0).is_err());
        assert_eq!(parse("version: STSv1\nmode: testing\nmx: a\nmax_age: 99999999999", "x", 0).unwrap().max_age, MAX_AGE_LIMIT);
        assert_eq!(dechunk("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"), "hello world");
    }
}
