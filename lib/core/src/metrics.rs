//! DELIVERY METRICS in the Prometheus text format (0.0.4) on the health
//! listener's `/metrics` — what obsv and moni scrape:
//!
//! - `ao_mail_queue_messages{state}` — queued, deferred, failed (gauge);
//! - `ao_mail_queue_oldest_seconds` — the oldest waiting message's age;
//! - `ao_mail_submitted_total` — messages the listener took;
//! - `ao_mail_attempts_total{outcome,mode,domain}` — delivered, deferred,
//!   failed per recipient domain and the way it went (direct, provider);
//! - `ao_mail_tls_total{result,policy}` — the TLS of each session to an
//!   exchanger: result ok | failure, policy none | mta-sts | dane;
//! - `ao_mail_throttled_total{domain}` — 421/451 throttling replies.
//!
//! Domains are counted up to [`MAX_DOMAINS`]; the rest are `other` (a
//! bounded label set). No address, no local part, no subject.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// The recipient domains counted by name; beyond, `other`.
pub const MAX_DOMAINS: usize = 200;

/// The process's counters.
pub static GLOBAL: Metrics = Metrics::new();

/// The counters.
pub struct Metrics {
    submitted: AtomicU64,
    attempts: Mutex<BTreeMap<(String, String, String), u64>>,
    tls: Mutex<BTreeMap<(String, String), u64>>,
    throttled: Mutex<BTreeMap<String, u64>>,
}

impl Default for Metrics {
    fn default() -> Self {
        Metrics::new()
    }
}

fn bump<K: Ord>(m: &Mutex<BTreeMap<K, u64>>, k: K) {
    *m.lock().unwrap_or_else(|p| p.into_inner()).entry(k).or_insert(0) += 1;
}

/// A label value escaped as the text format asks.
fn esc(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

impl Metrics {
    pub const fn new() -> Metrics {
        Metrics { submitted: AtomicU64::new(0), attempts: Mutex::new(BTreeMap::new()), tls: Mutex::new(BTreeMap::new()), throttled: Mutex::new(BTreeMap::new()) }
    }

    fn domain(&self, d: &str) -> String {
        let m = self.attempts.lock().unwrap_or_else(|p| p.into_inner());
        let known = m.keys().any(|(_, _, x)| x == d);
        let n: std::collections::BTreeSet<&String> = m.keys().map(|(_, _, x)| x).collect();
        if known || n.len() < MAX_DOMAINS {
            d.to_string()
        } else {
            "other".into()
        }
    }

    pub fn queued(&self) {
        self.submitted.fetch_add(1, Ordering::Relaxed);
    }

    /// One recipient domain's outcome of an attempt.
    pub fn attempt(&self, outcome: &str, mode: &str, domain: &str) {
        let d = self.domain(domain);
        bump(&self.attempts, (outcome.to_string(), mode.to_string(), d));
    }

    pub fn tls(&self, ok: bool, policy: &str) {
        bump(&self.tls, ((if ok { "ok" } else { "failure" }).to_string(), policy.to_string()));
    }

    pub fn throttled(&self, domain: &str) {
        let d = self.domain(domain);
        bump(&self.throttled, d);
    }

    /// The text format; `queue` = (queued, deferred, failed, oldest age).
    pub fn render(&self, queue: Option<(usize, usize, usize, u64)>) -> String {
        let mut o = String::new();
        o.push_str("# HELP ao_mail_queue_messages Messages in the relay's queue by state.\n# TYPE ao_mail_queue_messages gauge\n");
        if let Some((q, d, f, age)) = queue {
            o.push_str(&format!("ao_mail_queue_messages{{state=\"queued\"}} {q}\nao_mail_queue_messages{{state=\"deferred\"}} {d}\nao_mail_queue_messages{{state=\"failed\"}} {f}\n"));
            o.push_str(&format!("# HELP ao_mail_queue_oldest_seconds The oldest waiting message's age.\n# TYPE ao_mail_queue_oldest_seconds gauge\nao_mail_queue_oldest_seconds {age}\n"));
        }
        o.push_str(&format!(
            "# HELP ao_mail_submitted_total Messages the submission listener took.\n# TYPE ao_mail_submitted_total counter\nao_mail_submitted_total {}\n",
            self.submitted.load(Ordering::Relaxed)
        ));
        o.push_str("# HELP ao_mail_attempts_total Delivery outcomes per recipient domain and way.\n# TYPE ao_mail_attempts_total counter\n");
        for ((out, mode, dom), n) in self.attempts.lock().unwrap_or_else(|p| p.into_inner()).iter() {
            o.push_str(&format!("ao_mail_attempts_total{{outcome=\"{}\",mode=\"{}\",domain=\"{}\"}} {n}\n", esc(out), esc(mode), esc(dom)));
        }
        o.push_str("# HELP ao_mail_tls_total TLS of the sessions to exchangers by result and policy.\n# TYPE ao_mail_tls_total counter\n");
        for ((res, pol), n) in self.tls.lock().unwrap_or_else(|p| p.into_inner()).iter() {
            o.push_str(&format!("ao_mail_tls_total{{result=\"{}\",policy=\"{}\"}} {n}\n", esc(res), esc(pol)));
        }
        o.push_str("# HELP ao_mail_throttled_total Throttling replies (421/451) per recipient domain.\n# TYPE ao_mail_throttled_total counter\n");
        for (dom, n) in self.throttled.lock().unwrap_or_else(|p| p.into_inner()).iter() {
            o.push_str(&format!("ao_mail_throttled_total{{domain=\"{}\"}} {n}\n", esc(dom)));
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_format_with_bounded_domains() {
        let m = Metrics::new();
        m.queued();
        m.attempt("delivered", "direct", "example.net");
        m.attempt("delivered", "direct", "example.net");
        m.attempt("deferred", "provider", "ex\"ample.org");
        m.tls(true, "mta-sts");
        m.throttled("example.net");
        let t = m.render(Some((1, 2, 3, 42)));
        assert!(t.contains("ao_mail_queue_messages{state=\"deferred\"} 2\n") && t.contains("ao_mail_queue_oldest_seconds 42\n"), "{t}");
        assert!(t.contains("ao_mail_submitted_total 1\n"));
        assert!(t.contains("ao_mail_attempts_total{outcome=\"delivered\",mode=\"direct\",domain=\"example.net\"} 2\n"), "{t}");
        assert!(t.contains("domain=\"ex\\\"ample.org\""), "{t}");
        assert!(t.contains("ao_mail_tls_total{result=\"ok\",policy=\"mta-sts\"} 1\n") && t.contains("ao_mail_throttled_total{domain=\"example.net\"} 1\n"));
        for i in 0..MAX_DOMAINS + 5 {
            m.attempt("delivered", "direct", &format!("d{i}.example"));
        }
        assert!(m.render(None).contains("domain=\"other\""));
    }
}
