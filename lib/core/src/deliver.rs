//! THE DELIVERY of a queued message, and the worker that runs it.
//!
//! - direct: the recipients grouped by domain; each domain's exchangers by
//!   preference (the MX lookup), the first that answers takes it; STARTTLS
//!   by the delivery's rule; a rate per recipient domain (the messages over
//!   it wait for the next minute); DKIM-signed when a signer is set and the
//!   From header's domain is its domain or below it.
//! - provider: the smarthost, all recipients in one session; its password
//!   resolved from its `safe://` reference for this attempt only.
//!
//! After an attempt: every recipient taken → the message leaves the queue;
//! a permanent refusal → that recipient failed; recipients left → the
//! message is deferred by the backoff, failed when past the expiry. A
//! failed message gets a bounce notice when `mail.bounce.to` names an
//! address (never for a bounce). Every outcome is an audit line.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::json;
use zeroize::Zeroizing;

use crate::addr::{redact, Addr};
use crate::config::{Delivery, Mode, Paths, Settings, TlsRule};
use crate::dns::{Exchangers, Resolver};
use crate::queue::{backoff, now, Queued, RcptState, State, Store};
use crate::smtp_client::{self, Failure, RcptResult, Session, Tls};

/// What an attempt came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Every recipient took it.
    Delivered,
    /// Recipients left; tried again at the time.
    Deferred(u64),
    /// Failed for good (refused or expired).
    Failed,
}

impl Outcome {
    pub fn word(&self) -> &'static str {
        match self {
            Outcome::Delivered => "delivered",
            Outcome::Deferred(_) => "deferred",
            Outcome::Failed => "failed",
        }
    }
}

/// The worker: the estate, the rate windows per domain.
pub struct Deliverer {
    pub paths: Paths,
    pub settings: Settings,
    pub store: Store,
    rate: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// The last outcome (for the state file and `show status`).
    pub last: Mutex<Option<serde_json::Value>>,
}

/// The secret a `safe://` reference names, read now.
pub fn read_secret(reference: &str, reason: &str) -> Result<Zeroizing<String>, String> {
    if !fndn_prim::secret::is_safe_ref(reference) {
        return Err("the provider's password is named by a safe:// reference only".into());
    }
    let r = fndn_prim::secret::SecretRef::parse(reference).map_err(|e| format!("password_ref: {e}"))?;
    let s = r.resolve("mail", reason).map_err(|e| format!("password_ref: {e}"))?;
    let text = s.text().ok_or("password_ref: the value is no UTF-8 text")?;
    Ok(Zeroizing::new(text.trim().to_string()))
}

/// The DKIM key of the delivery: the reference's, else the generated file.
pub fn dkim_key(paths: &Paths, d: &Delivery) -> Result<Option<aws_lc_rs::rsa::KeyPair>, String> {
    if d.dkim.domain.is_empty() {
        return Ok(None);
    }
    let bytes: Vec<u8> = if d.dkim.key_ref.is_empty() {
        let p = key_path(paths, &d.dkim.domain, &d.dkim.selector);
        std::fs::read(&p).map_err(|e| format!("the DKIM key {}: {e} — `aoex mail set delivery --dkim-domain … --dkim-selector …` generates it", p.display()))?
    } else {
        let r = fndn_prim::secret::SecretRef::parse(&d.dkim.key_ref).map_err(|e| format!("dkim key_ref: {e}"))?;
        r.resolve("mail", "DKIM signing").map_err(|e| format!("dkim key_ref: {e}"))?.expose().to_vec()
    };
    crate::dkim::load(&bytes).map(Some)
}

/// Where the generated key of `domain` and `selector` lives.
pub fn key_path(paths: &Paths, domain: &str, selector: &str) -> std::path::PathBuf {
    paths.dkim_dir().join(format!("{domain}.{selector}.pem"))
}

/// The From header's domain of a message.
fn header_from_domain(data: &[u8]) -> Option<String> {
    let (h, _) = crate::dkim::split(data);
    h.iter().find(|(n, _)| n.trim().eq_ignore_ascii_case("from")).and_then(|(_, v)| Addr::parse(&v.replace("\r\n", " ")).ok()).map(|a| a.domain)
}

impl Deliverer {
    pub fn new(paths: Paths, settings: Settings) -> Deliverer {
        let store = Store::new(&paths);
        Deliverer { paths, settings, store, rate: Mutex::new(HashMap::new()), last: Mutex::new(None) }
    }

    fn resolver(&self) -> Result<Resolver, String> {
        Resolver::new(&self.settings.resolver, Duration::from_secs(self.settings.timeout_secs.min(10)))
    }

    /// Takes one message to `domain` under its rate, or says when to wait.
    fn take_rate(&self, domain: &str, per_minute: u32) -> bool {
        let mut m = self.rate.lock().unwrap_or_else(|p| p.into_inner());
        let w = m.entry(domain.to_string()).or_default();
        let now = Instant::now();
        while w.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
            w.pop_front();
        }
        if w.len() as u32 >= per_minute {
            return false;
        }
        w.push_back(now);
        true
    }

    /// The message as it goes out: signed when the delivery signs for its
    /// From domain.
    fn prepared(&self, d: &Delivery, data: Vec<u8>) -> Result<Vec<u8>, Failure> {
        let Some(key) = dkim_key(&self.paths, d).map_err(Failure::temp)? else { return Ok(data) };
        let from = header_from_domain(&data).unwrap_or_default();
        if from != d.dkim.domain && !from.ends_with(&format!(".{}", d.dkim.domain)) {
            return Ok(data);
        }
        let h = crate::dkim::sign(&data, &d.dkim.domain, &d.dkim.selector, &key, now()).map_err(Failure::temp)?;
        let mut out = h.into_bytes();
        out.extend_from_slice(&crate::dkim::crlf(&data));
        Ok(out)
    }

    /// One attempt at `q`'s pending recipients; the message's state saved
    /// (or the message removed when delivered); an audit line.
    pub fn attempt(&self, q: &mut Queued) -> Outcome {
        if !Delivery::exists(&self.settings.config_file) {
            return self.settle(q, &[], Some(Failure::temp("no delivery is set yet — `aoex mail set delivery`")), Mode::Provider);
        }
        let d = match Delivery::load(&self.settings.config_file) {
            Ok(d) => d,
            Err(e) => return self.settle(q, &[], Some(Failure::temp(format!("the delivery file: {e}"))), Mode::Direct),
        };
        let data = match self.store.body(q) {
            Ok(b) => b,
            Err(e) => return self.settle(q, &[], Some(Failure::perm(format!("the message's body is gone: {e}"))), d.mode),
        };
        let data = match self.prepared(&d, data) {
            Ok(b) => b,
            Err(f) => return self.settle(q, &[], Some(f), d.mode),
        };
        let pending: Vec<String> = q.pending().into_iter().map(|r| r.addr.clone()).collect();
        let mut results: Vec<(String, RcptResult)> = Vec::new();
        let mut whole: Option<Failure> = None;
        match d.mode {
            Mode::Provider => {
                let p = d.provider.clone().unwrap_or_default();
                match self.via_provider(&p, &q.from, &pending, &data) {
                    Ok(r) => results.extend(pending.iter().cloned().zip(r)),
                    Err(f) => whole = Some(f),
                }
            }
            Mode::Direct => {
                let mut by_domain: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for a in &pending {
                    let dom = Addr::parse(a).map(|x| x.domain).unwrap_or_default();
                    by_domain.entry(dom).or_default().push(a.clone());
                }
                for (dom, rcpts) in by_domain {
                    let rate = d.direct.rate(&self.settings);
                    if !self.take_rate(&dom, rate) {
                        for r in rcpts {
                            results.push((r, RcptResult::Temporary(format!("the rate for {dom} ({rate} a minute) is used up"))));
                        }
                        continue;
                    }
                    match self.direct(&dom, d.direct.tls(&self.settings), &q.from, &rcpts, &data) {
                        Ok(r) => results.extend(rcpts.into_iter().zip(r)),
                        Err(f) => {
                            for r in rcpts {
                                results.push((r, if f.permanent { RcptResult::Permanent(f.why.clone()) } else { RcptResult::Temporary(f.why.clone()) }));
                            }
                        }
                    }
                }
            }
        }
        self.settle(q, &results, whole, d.mode)
    }

    fn via_provider(&self, p: &crate::config::Smarthost, from: &str, rcpts: &[String], data: &[u8]) -> Result<Vec<RcptResult>, Failure> {
        let login = if p.smtp_user.is_empty() {
            None
        } else {
            let pw = if p.password_ref.is_empty() { Zeroizing::new(String::new()) } else { read_secret(&p.password_ref, "mail delivery through the provider").map_err(Failure::temp)? };
            Some((p.smtp_user.as_str(), pw))
        };
        let tls = if p.ssl {
            Tls::Implicit
        } else if p.starttls {
            Tls::Required
        } else {
            Tls::Never
        };
        let resolver = self.resolver().map_err(Failure::temp)?;
        let addrs = resolver.addresses(&p.host, p.port);
        let tcp = smtp_client::connect(&addrs, Duration::from_secs(self.settings.timeout_secs))?;
        let ca = self.settings.extra_ca().map_err(Failure::temp)?;
        let s = Session { helo: &self.settings.helo, host: &p.host, tls, login, timeout: Duration::from_secs(self.settings.timeout_secs), extra_ca: &ca };
        smtp_client::send(tcp, &s, from, rcpts, data)
    }

    fn direct(&self, domain: &str, rule: TlsRule, from: &str, rcpts: &[String], data: &[u8]) -> Result<Vec<RcptResult>, Failure> {
        let resolver = self.resolver().map_err(Failure::temp)?;
        let hosts = match resolver.exchangers(domain).map_err(|e| Failure::temp(format!("the MX lookup of {domain}: {e}")))? {
            Exchangers::None(why) => return Err(Failure::perm(why)),
            Exchangers::Hosts(h) => h,
        };
        let tls = match rule {
            TlsRule::Opportunistic => Tls::Opportunistic,
            TlsRule::Required => Tls::Required,
        };
        let ca = self.settings.extra_ca().map_err(Failure::temp)?;
        let mut last = Failure::temp(format!("{domain}: no exchanger answered"));
        for h in hosts {
            let addrs = resolver.addresses(&h, self.settings.mx_port);
            if addrs.is_empty() {
                last = Failure::temp(format!("{h}: no address"));
                continue;
            }
            let tcp = match smtp_client::connect(&addrs, Duration::from_secs(self.settings.timeout_secs)) {
                Ok(t) => t,
                Err(f) => {
                    last = f;
                    continue;
                }
            };
            let s = Session { helo: &self.settings.helo, host: &h, tls, login: None, timeout: Duration::from_secs(self.settings.timeout_secs), extra_ca: &ca };
            match smtp_client::send(tcp, &s, from, rcpts, data) {
                Ok(r) => return Ok(r),
                Err(f) if f.permanent => return Err(f),
                Err(f) => last = f,
            }
        }
        Err(last)
    }

    /// The results written into the message; the outcome.
    fn settle(&self, q: &mut Queued, results: &[(String, RcptResult)], whole: Option<Failure>, mode: Mode) -> Outcome {
        q.attempts += 1;
        let mut reason = String::new();
        if let Some(f) = &whole {
            reason = redact(&f.why);
            for r in q.rcpts.iter_mut().filter(|r| r.state == RcptState::Pending) {
                r.error = reason.clone();
                if f.permanent {
                    r.state = RcptState::Failed;
                }
            }
        }
        for (addr, res) in results {
            if let Some(r) = q.rcpts.iter_mut().find(|r| &r.addr == addr && r.state == RcptState::Pending) {
                match res {
                    RcptResult::Accepted => {
                        r.state = RcptState::Sent;
                        r.error.clear();
                    }
                    RcptResult::Temporary(t) => {
                        r.error = redact(t);
                        reason = r.error.clone();
                    }
                    RcptResult::Permanent(t) => {
                        r.state = RcptState::Failed;
                        r.error = redact(t);
                        reason = r.error.clone();
                    }
                }
            }
        }
        let sent = q.rcpts.iter().filter(|r| r.state == RcptState::Sent).count();
        let failed = q.rcpts.iter().filter(|r| r.state == RcptState::Failed).count();
        let pending = q.rcpts.iter().filter(|r| r.state == RcptState::Pending).count();
        let expired = pending > 0 && now().saturating_sub(q.received) >= self.settings.expiry_secs;
        let outcome = if pending == 0 && failed == 0 {
            let _ = self.store.remove(&q.id);
            Outcome::Delivered
        } else if pending == 0 || expired {
            if expired {
                reason = format!("expired after {} s undelivered: {reason}", self.settings.expiry_secs);
                for r in q.rcpts.iter_mut().filter(|r| r.state == RcptState::Pending) {
                    r.state = RcptState::Failed;
                }
            }
            let _ = self.store.fail(q, &reason);
            self.bounce(q, &reason);
            Outcome::Failed
        } else {
            q.state = State::Deferred;
            q.last_error = reason.clone();
            q.next_attempt = now() + backoff(&self.settings.retry_backoff, q.attempts);
            let _ = self.store.save(q);
            Outcome::Deferred(q.next_attempt)
        };
        let line = json!({
            "at": crate::audit::now(),
            "action": outcome.word(),
            "id": q.id,
            "mode": mode.word(),
            "from_domain": q.from_domain(),
            "domains": q.domains(),
            "sent": sent,
            "failed": q.rcpts.iter().filter(|r| r.state == RcptState::Failed).count(),
            "pending": q.rcpts.iter().filter(|r| r.state == RcptState::Pending).count(),
            "attempts": q.attempts,
            "error": if matches!(outcome, Outcome::Delivered) { String::new() } else { reason },
        });
        crate::audit::log(&line);
        let _ = crate::audit::append(&self.paths.audit_file(), &line);
        *self.last.lock().unwrap_or_else(|p| p.into_inner()) = Some(line);
        outcome
    }

    /// The bounce notice of a failed message (to `mail.bounce.to`; never
    /// for a bounce itself, never when no address is set).
    fn bounce(&self, q: &Queued, reason: &str) {
        if self.settings.bounce_to.is_empty() || q.from.is_empty() {
            return;
        }
        let Ok(to) = Addr::parse(&self.settings.bounce_to) else { return };
        let body = format!(
            "From: AO mail relay <mailer-daemon@{helo}>\r\nTo: {to}\r\nSubject: Undelivered mail {id}\r\nDate: {date}\r\nAuto-Submitted: auto-replied\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nThe relay on {helo} could not deliver message {id}.\r\nSender domain: {from}\r\nRecipient domains: {doms}\r\nAttempts: {n}\r\nReason: {reason}\r\n\r\n`aoex mail show queue --state failed` lists it; `aoex mail retry message --id {id}` tries it again.\r\n",
            helo = self.settings.helo,
            to = to.full(),
            id = q.id,
            date = crate::smtp_server::rfc5322_date(),
            from = q.from_domain(),
            doms = q.domains().join(", "),
            n = q.attempts,
        );
        if let Ok(b) = self.store.enqueue("", &[to.full()], body.as_bytes(), "relay") {
            let line = json!({"at": crate::audit::now(), "action": "bounce-queued", "id": b.id, "for": q.id, "domains": b.domains()});
            crate::audit::log(&line);
            let _ = crate::audit::append(&self.paths.audit_file(), &line);
        }
    }

    /// Every message due now, once; the number tried.
    pub fn run_once(&self) -> usize {
        let Ok(all) = self.store.list() else { return 0 };
        let t = now();
        let mut n = 0;
        for mut q in all.into_iter().filter(|q| q.state != State::Failed && q.next_attempt <= t) {
            self.attempt(&mut q);
            n += 1;
        }
        n
    }

    /// The worker: a pass when woken, else every `tick`, until `stop`.
    pub fn run(&self, wake: Receiver<()>, stop: &AtomicBool, tick: Duration) {
        while !stop.load(Ordering::SeqCst) {
            self.run_once();
            let _ = wake.recv_timeout(tick);
            while wake.try_recv().is_ok() {}
        }
    }
}
