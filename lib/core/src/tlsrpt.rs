//! SMTP TLS REPORTING (RFC 8460), the sending side: every TLS session of
//! direct delivery is counted per day and recipient (policy) domain — the
//! policy in force (MTA-STS `sts`, DANE `tlsa`, or `no-policy-found`),
//! successes, and failures by their RFC type — in
//! `$AO_DATA/mail/tlsrpt/<YYYY-MM-DD>.json`. Once a day is over, a domain
//! that publishes `_smtp._tls.<domain>` TXT `v=TLSRPTv1; rua=mailto:…` is
//! sent its report: to a `mailto:` address as a mail through the relay's own
//! queue (`application/tlsrpt+json`), to an `https:` one as an HTTP POST of
//! `application/tlsrpt+gzip` (RFC 8460 §5.4).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::{Paths, Settings};
use crate::dns::Resolver;

/// One domain's day.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Day {
    /// sts | tlsa | no-policy-found
    pub policy_type: String,
    #[serde(default)]
    pub policy_string: Vec<String>,
    #[serde(default)]
    pub mx_host: Vec<String>,
    pub success: u64,
    /// "<failure type> <receiving mx>" → count
    #[serde(default)]
    pub failures: BTreeMap<String, u64>,
}

/// The day (UTC) of `t` seconds: `YYYY-MM-DD`.
pub fn day_of(t: u64) -> String {
    let d = time::OffsetDateTime::from_unix_timestamp(t as i64).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let f = time::macros::format_description!("[year]-[month]-[day]");
    d.format(&f).unwrap_or_default()
}

fn day_file(paths: &Paths, day: &str) -> std::path::PathBuf {
    paths.tlsrpt_dir().join(format!("{day}.json"))
}

/// The days' records.
pub fn load(paths: &Paths, day: &str) -> BTreeMap<String, Day> {
    std::fs::read(day_file(paths, day)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Counts one session to `domain`'s exchanger `mx`: ok, or the failure type
/// (starttls-not-supported, certificate-host-mismatch, certificate-expired,
/// certificate-not-trusted, validation-failure, tlsa-invalid, dane-required,
/// sts-policy-fetch-error, sts-webpki-invalid).
#[allow(clippy::too_many_arguments)]
pub fn record(paths: &Paths, t: u64, domain: &str, policy_type: &str, policy: &[String], patterns: &[String], mx: &str, failure: Option<&str>) {
    let day = day_of(t);
    let mut all = load(paths, &day);
    let d = all.entry(domain.to_string()).or_default();
    d.policy_type = policy_type.to_string();
    d.policy_string = policy.to_vec();
    d.mx_host = patterns.to_vec();
    match failure {
        None => d.success += 1,
        Some(f) => *d.failures.entry(format!("{f} {mx}")).or_insert(0) += 1,
    }
    let _ = crate::queue::write_atomic(&day_file(paths, &day), &serde_json::to_vec_pretty(&all).unwrap_or_default(), 0o640);
}

/// The failure type of a TLS failure's reason.
pub fn failure_type(why: &str) -> &'static str {
    let w = why.to_ascii_lowercase();
    if w.contains("offers no starttls") || w.contains("starttls refused") {
        "starttls-not-supported"
    } else if w.contains("tlsa") || w.contains("dane") {
        "tlsa-invalid"
    } else if w.contains("notvalidforname") || w.contains("not valid for name") || w.contains("name") && w.contains("certificate") {
        "certificate-host-mismatch"
    } else if w.contains("expired") {
        "certificate-expired"
    } else if w.contains("unknownissuer") || w.contains("unknown issuer") || w.contains("certificate") {
        "certificate-not-trusted"
    } else {
        "validation-failure"
    }
}

/// The addresses `domain` publishes for TLS reports (`https://…`,
/// `mailto:…`); an error where the DNS gives no answer.
fn published(r: &Resolver, domain: &str) -> Result<Vec<String>, String> {
    let txt = r.txt(&format!("_smtp._tls.{domain}"))?;
    Ok(txt
        .iter()
        .filter(|t| t.trim_start().starts_with("v=TLSRPTv1"))
        .flat_map(|t| t.split(';').filter_map(|p| p.trim().strip_prefix("rua=")).flat_map(|v| v.split(',')).map(|u| u.trim().to_string()).collect::<Vec<_>>())
        .filter(|u| u.starts_with("https://") || u.strip_prefix("mailto:").is_some_and(|a| crate::addr::Addr::parse(a).is_ok()))
        .collect())
}

/// CRC-32 (IEEE) of `data`, as gzip keeps it.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

/// `data` as a gzip member of stored (uncompressed) deflate blocks — what
/// `application/tlsrpt+gzip` asks, without a compressor.
pub fn gzip_stored(data: &[u8]) -> Vec<u8> {
    let mut o = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let chunks: Vec<&[u8]> = if data.is_empty() { vec![&[][..]] } else { data.chunks(65_535).collect() };
    for (i, c) in chunks.iter().enumerate() {
        o.push(u8::from(i + 1 == chunks.len()));
        let n = c.len() as u16;
        o.extend_from_slice(&n.to_le_bytes());
        o.extend_from_slice(&(!n).to_le_bytes());
        o.extend_from_slice(c);
    }
    o.extend_from_slice(&crc32(data).to_le_bytes());
    o.extend_from_slice(&(data.len() as u32).to_le_bytes());
    o
}

/// POSTs a report to an https: rua: the HTTP status.
pub fn post(r: &Resolver, s: &Settings, url: &str, report: &serde_json::Value) -> Result<u16, String> {
    let rest = url.strip_prefix("https://").ok_or("not an https URL")?;
    let (hostport, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/".into()));
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| format!("{url}: the port"))?),
        None => (hostport.to_string(), 443),
    };
    let body = gzip_stored(serde_json::to_string(report).unwrap_or_default().as_bytes());
    let ca = s.extra_ca().unwrap_or_default();
    crate::mtasts::https_post(r, &host, port, &path, "application/tlsrpt+gzip", &body, &ca, std::time::Duration::from_secs(s.timeout_secs.min(30)))
}

/// The RFC 8460 report of `domain` for `day`.
pub fn report(s: &Settings, day: &str, domain: &str, d: &Day, contact: &str) -> serde_json::Value {
    let failures: Vec<_> = d
        .failures
        .iter()
        .map(|(k, n)| {
            let (ft, mx) = k.split_once(' ').unwrap_or((k, ""));
            json!({"result-type": ft, "sending-mta-ip": "", "receiving-mx-hostname": mx, "failed-session-count": n})
        })
        .collect();
    json!({
        "organization-name": s.tlsrpt_org,
        "date-range": {"start-datetime": format!("{day}T00:00:00Z"), "end-datetime": format!("{day}T23:59:59Z")},
        "contact-info": contact,
        "report-id": format!("{day}-{domain}@{}", s.helo),
        "policies": [{
            "policy": {"policy-type": d.policy_type, "policy-string": d.policy_string, "policy-domain": domain, "mx-host": d.mx_host},
            "summary": {"total-successful-session-count": d.success, "total-failure-session-count": d.failures.values().sum::<u64>()},
            "failure-details": failures,
        }],
    })
}

/// The report as a mail (multipart/report; report-type=tlsrpt).
pub fn mail(s: &Settings, from: &str, to: &str, domain: &str, day: &str, report: &serde_json::Value) -> Vec<u8> {
    let b = format!("tlsrpt-{}", crate::queue::new_id());
    let id = report["report-id"].as_str().unwrap_or("");
    format!(
        "From: TLS reporting <{from}>\r\nTo: <{to}>\r\nSubject: Report Domain: {domain} Submitter: {sub} Report-ID: <{id}>\r\nDate: {date}\r\nTLS-Report-Domain: {domain}\r\nTLS-Report-Submitter: {sub}\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=\"tlsrpt\"; boundary=\"{b}\"\r\n\r\n--{b}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nThe SMTP TLS report of {sub} for {domain}, {day} (RFC 8460).\r\n\r\n--{b}\r\nContent-Type: application/tlsrpt+json\r\nContent-Disposition: attachment; filename=\"{sub}!{domain}!{day}.json\"\r\n\r\n{json}\r\n--{b}--\r\n",
        sub = s.tlsrpt_org,
        date = crate::smtp_server::rfc5322_date(),
        json = serde_json::to_string(report).unwrap_or_default(),
    )
    .into_bytes()
}

/// How long a report that could not be handed over is tried again (every
/// hour), counted from the end of its day: RFC 8460 §5.4 asks for 24 hours.
const REPORT_TRIES_SECS: u64 = 2 * 86_400;

/// What was handed over of a day, one `<domain> <address>` a line, so that a
/// second attempt sends only what is missing.
fn told_file(paths: &Paths, day: &str) -> std::path::PathBuf {
    paths.tlsrpt_dir().join(format!("{day}.told"))
}

/// Queues the reports of every finished day not sent yet (once per day,
/// domain and address; a domain without a rua gets none): the number handed
/// over. One that fails is tried again at the next call until
/// [`REPORT_TRIES_SECS`] are over.
pub fn send_due(paths: &Paths, s: &Settings, r: &Resolver, from: &str, t: u64) -> usize {
    let today = day_of(t);
    let last_try = day_of(t.saturating_sub(REPORT_TRIES_SECS));
    let Ok(rd) = std::fs::read_dir(paths.tlsrpt_dir()) else { return 0 };
    let mut n = 0;
    let store = crate::queue::Store::new(paths);
    let say = |v: serde_json::Value| {
        crate::audit::log(&v);
        let _ = crate::audit::append(&paths.audit_file(), &v);
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(day) = name.strip_suffix(".json") else { continue };
        if day >= today.as_str() || day.len() != 10 || paths.tlsrpt_dir().join(format!("{day}.sent")).exists() {
            continue;
        }
        let mut told: Vec<String> = std::fs::read_to_string(told_file(paths, day)).unwrap_or_default().lines().map(str::to_string).collect();
        let mut missing = 0;
        for (domain, d) in load(paths, day) {
            let urls = match published(r, &domain) {
                Ok(u) => u,
                Err(e) => {
                    missing += 1;
                    say(json!({"at": crate::audit::now(), "action": "tlsrpt-failed", "day": day, "domain": domain, "error": crate::addr::redact(&e)}));
                    continue;
                }
            };
            for url in urls {
                let key = format!("{domain} {url}");
                if told.contains(&key) {
                    continue;
                }
                let rep = report(s, day, &domain, &d, from);
                let ok = if let Some(to) = url.strip_prefix("mailto:") {
                    let queued = store.enqueue(from, &[to.to_string()], &mail(s, from, to, &domain, day, &rep), "relay").is_ok();
                    say(json!({"at": crate::audit::now(), "action": if queued { "tlsrpt-queued" } else { "tlsrpt-failed" }, "day": day, "domain": domain}));
                    queued
                } else {
                    let code = post(r, s, &url, &rep);
                    say(json!({"at": crate::audit::now(), "action": "tlsrpt-posted", "day": day, "domain": domain, "status": code.as_ref().map(|c| c.to_string()).unwrap_or_else(|e| crate::addr::redact(e))}));
                    matches!(code, Ok(200..=299))
                };
                if ok {
                    n += 1;
                    told.push(key);
                    // written at once: a stop here sends none of them again
                    let _ = crate::queue::write_atomic(&told_file(paths, day), (told.join("\n") + "\n").as_bytes(), 0o640);
                } else {
                    missing += 1;
                }
            }
        }
        if missing == 0 || day < last_try.as_str() {
            let _ = crate::queue::write_atomic(&paths.tlsrpt_dir().join(format!("{day}.sent")), b"", 0o640);
            let _ = std::fs::remove_file(told_file(paths, day));
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{standin, Rdata, T_TXT};

    #[test]
    fn a_report_that_could_not_be_handed_over_is_tried_again_and_no_other_twice() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths { home: d.path().join("h"), data: d.path().join("d") };
        let s = Settings::load(&paths, &|k| (k == "AO_MAIL_SMTP_HELO").then(|| "relay.example.org".into())).unwrap();
        let now = crate::queue::now();
        record(&paths, now - 86_400, "example.net", "sts", &[], &[], "mx.example.net", None);
        let wait = std::time::Duration::from_millis(300);
        let from = "noreply@relay.example.org";
        // no DNS: nobody knows where the report goes
        let deaf = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let none = Resolver::new(&[deaf.local_addr().unwrap().to_string()], wait).unwrap();
        assert_eq!(send_due(&paths, &s, &none, from, now), 0);
        // the mail is queued; the https address (no such host) takes nothing
        let a = standin(|n, t| match (n, t) {
            ("_smtp._tls.example.net", T_TXT) => Some(vec![Rdata::Txt("v=TLSRPTv1; rua=mailto:tls@example.net,https://r.example.net/x".into())]),
            _ => None,
        });
        let r = Resolver::new(&[a.to_string()], wait).unwrap();
        assert_eq!(send_due(&paths, &s, &r, from, now), 1, "the DNS answers again: the report is not lost");
        let sent = paths.tlsrpt_dir().join(format!("{}.sent", day_of(now - 86_400)));
        assert!(!sent.exists(), "the https address still waits for it");
        assert_eq!(send_due(&paths, &s, &r, from, now), 0, "the mail does not go twice");
        assert_eq!(crate::queue::Store::new(&paths).list().unwrap().len(), 1);
        // given up after its time
        send_due(&paths, &s, &r, from, now + 3 * 86_400);
        assert!(sent.exists());
    }

    #[test]
    fn a_day_is_counted_and_reported_to_the_published_address_once() {
        let d = tempfile::tempdir().unwrap();
        let paths = Paths { home: d.path().join("h"), data: d.path().join("d") };
        let s = Settings::load(&paths, &|k| (k == "AO_MAIL_SMTP_HELO").then(|| "relay.example.org".into())).unwrap();
        let yesterday = crate::queue::now() - 86_400;
        record(&paths, yesterday, "example.net", "sts", &["version: STSv1".into()], &["mx.example.net".into()], "mx.example.net", None);
        record(&paths, yesterday, "example.net", "sts", &[], &[], "mx.example.net", Some("certificate-expired"));
        record(&paths, crate::queue::now(), "example.net", "sts", &[], &[], "mx.example.net", None);
        let day = load(&paths, &day_of(yesterday));
        assert_eq!((day["example.net"].success, day["example.net"].failures["certificate-expired mx.example.net"]), (1, 1));
        let a = standin(|n, t| match (n, t) {
            ("_smtp._tls.example.net", T_TXT) => Some(vec![Rdata::Txt("v=TLSRPTv1; rua=mailto:tls@example.net,https://r.example.net/x".into())]),
            _ => None,
        });
        let r = Resolver::new(&[a.to_string()], std::time::Duration::from_secs(2)).unwrap();
        assert_eq!(published(&r, "example.net").unwrap(), vec!["mailto:tls@example.net", "https://r.example.net/x"]);
        assert_eq!(send_due(&paths, &s, &r, "noreply@relay.example.org", crate::queue::now()), 1, "yesterday's, not today's");
        assert_eq!(send_due(&paths, &s, &r, "noreply@relay.example.org", crate::queue::now()), 0, "once");
        let q = crate::queue::Store::new(&paths).list().unwrap();
        let body = String::from_utf8(crate::queue::Store::new(&paths).body(&q[0]).unwrap()).unwrap();
        assert!(body.contains("application/tlsrpt+json") && body.contains("\"total-failure-session-count\":1") && body.contains("TLS-Report-Domain: example.net"), "{body}");
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        let gz = gzip_stored(b"hello");
        assert_eq!((&gz[..3], gz.len()), (&[0x1f, 0x8b, 8][..], 10 + 5 + 5 + 8));
        assert_eq!(&gz[15..20], b"hello");
        let gzip_ok = std::process::Command::new("gzip").arg("-t").stdin(std::process::Stdio::piped()).spawn().and_then(|mut c| {
            use std::io::Write as _;
            c.stdin.take().unwrap().write_all(&gzip_stored(&vec![b'x'; 70_000]))?;
            c.wait()
        });
        if let Ok(st) = gzip_ok {
            assert!(st.success(), "gzip -t accepts the stored member");
        }
        assert_eq!(failure_type("relay.example offers no STARTTLS and the delivery requires TLS"), "starttls-not-supported");
        assert_eq!(failure_type("tls handshake with x: invalid peer certificate: UnknownIssuer"), "certificate-not-trusted");
        assert_eq!(failure_type("DANE: the certificate matches none of the exchanger's TLSA records"), "tlsa-invalid");
    }
}
