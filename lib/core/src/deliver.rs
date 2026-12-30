//! THE DELIVERY of a queued message, and the worker that runs it.
//!
//! - direct: the recipients grouped by domain; each domain's exchangers by
//!   preference (the MX lookup), the first that answers takes it; STARTTLS
//!   by the delivery's rule; a rate per recipient domain (the messages over
//!   it wait for the next minute); DKIM-signed when a signer is set and the
//!   From header's domain is its domain or below it.
//! - provider: the smarthost, all recipients in one session; its password
//!   resolved from its `safe://` reference for this attempt only; the
//!   further smarthosts (`fallbacks`) in order when one does not answer or
//!   answers 4xx for the whole message; direct delivery last when
//!   `fallback_direct` says so; a smarthost's own rate per minute.
//! - routes: a recipient domain with a route of its own goes its way
//!   (direct, or its own smarthost) whatever the mode.
//! - direct, the transport security: DANE when the exchanger's TLSA records
//!   are DNSSEC-validated ([`crate::dane`]), else the domain's MTA-STS
//!   policy ([`crate::mtasts`]: enforce = matching MX and a verified
//!   certificate), else the TLS rule; every session counted for TLS-RPT
//!   ([`crate::tlsrpt`]); `TLS-Required: No` switches DANE and MTA-STS off
//!   for the message; REQUIRETLS asks a verified, authenticated hop that
//!   offers REQUIRETLS. A domain that throttles (421, a 4xx naming a rate)
//!   is paused (`mail.shaping.pause`, doubling to an hour).
//! - SMTPUTF8 and DSN are passed on when the next hop offers them.
//!
//! After an attempt: every recipient taken → the message leaves the queue;
//! a permanent refusal → that recipient failed; recipients left → the
//! message is deferred by the backoff, failed when past the expiry. A
//! failed message gets a bounce notice when `mail.bounce.to` names an
//! address (never for a bounce), and the sender its delivery status
//! notification ([`crate::dsn`]). Every outcome is an audit line and a
//! metric ([`crate::metrics`]).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::json;
use zeroize::Zeroizing;

use crate::addr::{redact, Addr};
use crate::config::{Delivery, Mode, Paths, Settings, Smarthost, TlsRule};
use crate::dns::{Exchangers, Resolver};
use crate::queue::{backoff, now, Envelope, Queued, RcptState, State, Store};
use crate::smtp_client::{self, Ext, Failure, RcptResult, Sent, Session, Tls};

/// What an attempt came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Every recipient took it.
    Delivered,
    /// Recipients left; tried again at the time.
    Deferred(u64),
    /// Failed for good (refused or expired).
    Failed,
    /// Taken out of the queue by a person meanwhile (`drop message`): nothing was sent, nobody is told.
    Dropped,
}

impl Outcome {
    pub fn word(&self) -> &'static str {
        match self {
            Outcome::Delivered => "delivered",
            Outcome::Deferred(_) => "deferred",
            Outcome::Failed => "failed",
            Outcome::Dropped => "dropped",
        }
    }
}

/// What the disk is to hold of a message after an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keep {
    /// its state: recipients are left
    Waiting,
    /// nothing: every recipient has it
    Delivered,
    /// it is with the failed ones
    Failed,
}

/// The worker: the estate, the rate windows per domain and smarthost, the
/// throttled domains' pauses.
pub struct Deliverer {
    pub paths: Paths,
    pub settings: Settings,
    pub store: Store,
    rate: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// A throttling domain: until when it waits, the pause it got.
    paused: Mutex<HashMap<String, (u64, u64)>>,
    /// The last outcome (for the state file and `show status`).
    pub last: Mutex<Option<serde_json::Value>>,
    /// When the TLS reports were last looked at.
    reports_at: Mutex<u64>,
    /// A pass queued a message of its own (a DSN, a bounce notice): the worker passes again at once.
    queued_own: AtomicBool,
    /// What an attempt came to and the disk did not take (full, gone): the message as it is now. Without it the next
    /// pass would read the old state and send the mail again to those who have it.
    unsaved: Mutex<HashMap<String, (Queued, Keep)>>,
    /// The envelopes that do not read, already told.
    unread: Mutex<HashSet<PathBuf>>,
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

/// A DKIM key's bytes: the reference's, else the generated file of `selector`.
fn key_bytes(paths: &Paths, domain: &str, selector: &str, key_ref: &str) -> Result<Vec<u8>, String> {
    if key_ref.is_empty() {
        let p = key_path(paths, domain, selector);
        std::fs::read(&p).map_err(|e| format!("the DKIM key {}: {e} — `aoex mail set delivery --dkim-domain … --dkim-selector …` generates it", p.display()))
    } else {
        let r = fndn_prim::secret::SecretRef::parse(key_ref).map_err(|e| format!("dkim key_ref: {e}"))?;
        Ok(r.resolve("mail", "DKIM signing").map_err(|e| format!("dkim key_ref: {e}"))?.expose().to_vec())
    }
}

/// The DKIM key of the delivery: the reference's, else the generated file.
pub fn dkim_key(paths: &Paths, d: &Delivery) -> Result<Option<aws_lc_rs::rsa::KeyPair>, String> {
    if d.dkim.domain.is_empty() {
        return Ok(None);
    }
    crate::dkim::load(&key_bytes(paths, &d.dkim.domain, &d.dkim.selector, &d.dkim.key_ref)?).map(Some)
}

/// The keys that sign at `t`: (selector, key) — RSA, and Ed25519 beside it
/// when set; a rotated key's old one until its switch time.
pub fn signing_keys(paths: &Paths, d: &Delivery, t: u64) -> Result<Vec<(String, crate::dkim::Key)>, String> {
    let mut out = Vec::new();
    for (alg, sel, kref) in d.dkim.signers(t) {
        out.push((sel.clone(), crate::dkim::load_any(&alg, &key_bytes(paths, &d.dkim.domain, &sel, &kref)?)?));
    }
    Ok(out)
}

/// The public record of one key of the delivery's domain.
pub fn key_record(paths: &Paths, d: &Delivery, alg: &str, selector: &str, key_ref: &str) -> Result<String, String> {
    crate::dkim::record_any(&crate::dkim::load_any(alg, &key_bytes(paths, &d.dkim.domain, selector, key_ref)?)?)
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

/// The way a recipient domain's mail goes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Way {
    Direct,
    /// The smarthosts in order, and whether direct delivery follows them.
    Hosts(Vec<SmarthostKey>, bool),
}

/// A smarthost as an ordered key (the delivery file's entry by its place).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SmarthostKey(String, u16, String, bool, bool, String, String, u32);

impl From<&Smarthost> for SmarthostKey {
    fn from(p: &Smarthost) -> Self {
        SmarthostKey(p.host.clone(), p.port, p.name.clone(), p.starttls, p.ssl, p.smtp_user.clone(), p.password_ref.clone(), p.rate_per_minute)
    }
}

impl SmarthostKey {
    fn host(&self) -> Smarthost {
        Smarthost { host: self.0.clone(), port: self.1, name: self.2.clone(), starttls: self.3, ssl: self.4, smtp_user: self.5.clone(), password_ref: self.6.clone(), rate_per_minute: self.7 }
    }
}

fn way_for(d: &Delivery, domain: &str) -> Way {
    let hosts = |v: Vec<Smarthost>| v.iter().map(SmarthostKey::from).collect::<Vec<_>>();
    match d.route_for(domain) {
        Some(r) if r.mode == Mode::Direct => Way::Direct,
        Some(r) => Way::Hosts(hosts(r.provider.clone().map(|p| vec![p]).unwrap_or_else(|| d.smarthosts())), d.fallback_direct),
        None if d.mode == Mode::Direct => Way::Direct,
        None => Way::Hosts(hosts(d.smarthosts()), d.fallback_direct),
    }
}

/// Is an answer a throttling one (421, or a 4xx naming a rate or too many)?
pub fn throttling(answer: &str) -> bool {
    let a = answer.to_ascii_lowercase();
    a.starts_with("421") || (a.starts_with('4') && (a.contains("rate") || a.contains("throttl") || a.contains("too many") || a.contains(" 4.7.28")))
}

/// The SMTP client's demands of a queued message.
fn ext_of(q: &Queued, rcpts: &[String]) -> Ext {
    let e: &Envelope = &q.envelope;
    let utf8 = Addr::parse(&q.from).map(|a| a.needs_utf8()).unwrap_or(false) || rcpts.iter().any(|r| Addr::parse(r).map(|a| a.needs_utf8()).unwrap_or(false));
    Ext {
        smtputf8: e.smtputf8,
        utf8_addresses: utf8,
        require_tls: e.require_tls,
        ret: e.ret.clone(),
        envid: e.envid.clone(),
        rcpt_dsn: rcpts.iter().map(|a| q.rcpts.iter().find(|r| &r.addr == a).map(|r| (r.notify.clone(), r.orcpt.clone())).unwrap_or_default()).collect(),
        dane: None,
    }
}

impl Deliverer {
    pub fn new(paths: Paths, settings: Settings) -> Deliverer {
        let store = Store::new(&paths);
        Deliverer {
            paths,
            settings,
            store,
            rate: Mutex::new(HashMap::new()),
            paused: Mutex::new(HashMap::new()),
            last: Mutex::new(None),
            reports_at: Mutex::new(0),
            queued_own: AtomicBool::new(false),
            unsaved: Mutex::new(HashMap::new()),
            unread: Mutex::new(HashSet::new()),
        }
    }

    fn resolver(&self) -> Result<Resolver, String> {
        Resolver::new(&self.settings.resolver, Duration::from_secs(self.settings.timeout_secs.min(10)))
    }

    /// Takes one message to `key` under its rate, or says until when to wait.
    fn take_rate(&self, key: &str, per_minute: u32) -> Result<(), u64> {
        let mut m = self.rate.lock().unwrap_or_else(|p| p.into_inner());
        let w = m.entry(key.to_string()).or_default();
        let now = Instant::now();
        while w.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
            w.pop_front();
        }
        if w.len() as u32 >= per_minute {
            let left = w.front().map(|t| Duration::from_secs(60).saturating_sub(now.duration_since(*t))).unwrap_or(Duration::from_secs(60));
            return Err(crate::queue::now() + left.as_secs() + 1);
        }
        w.push_back(now);
        Ok(())
    }

    /// The disk takes the message's state (or loses the message when it is delivered). What it does not take is kept
    /// here and tried again before the next attempt; the first time it is an audit line.
    fn keep(&self, q: &Queued, how: Keep) -> bool {
        let r = match how {
            Keep::Waiting => self.store.save(q),
            Keep::Delivered => self.store.remove(&q.id).map(|_| ()),
            Keep::Failed => self.store.fail(&mut q.clone(), &q.last_error),
        };
        let mut m = self.unsaved.lock().unwrap_or_else(|p| p.into_inner());
        match r {
            Ok(()) => {
                m.remove(&q.id);
                true
            }
            Err(e) => {
                if m.insert(q.id.clone(), (q.clone(), how)).is_none() {
                    let line = json!({"at": crate::audit::now(), "action": "queue-not-written", "id": q.id, "error": e.to_string()});
                    crate::audit::log(&line);
                    let _ = crate::audit::append(&self.paths.audit_file(), &line);
                }
                false
            }
        }
    }

    /// Until when `domain` waits after throttling (0 = it does not).
    pub fn paused_until(&self, domain: &str) -> u64 {
        self.paused.lock().unwrap_or_else(|p| p.into_inner()).get(domain).map(|(u, _)| *u).filter(|u| *u > now()).unwrap_or(0)
    }

    /// `domain` throttled: its pause starts (or doubles, to an hour).
    fn pause(&self, domain: &str) {
        let mut m = self.paused.lock().unwrap_or_else(|p| p.into_inner());
        let next = match m.get(domain) {
            Some((_, p)) => (p * 2).min(3600),
            None => self.settings.shaping_pause,
        };
        m.insert(domain.to_string(), (now() + next, next));
        crate::metrics::GLOBAL.throttled(domain);
        let line = json!({"at": crate::audit::now(), "action": "throttled", "domain": domain, "pause_secs": next});
        crate::audit::log(&line);
        let _ = crate::audit::append(&self.paths.audit_file(), &line);
    }

    /// A domain that delivered: its pause is over.
    fn unpause(&self, domain: &str) {
        self.paused.lock().unwrap_or_else(|p| p.into_inner()).remove(domain);
    }

    /// The message as it goes out: signed when the delivery signs for its
    /// From domain (RSA, and Ed25519 beside it when set).
    fn prepared(&self, d: &Delivery, data: Vec<u8>) -> Result<Vec<u8>, Failure> {
        if d.dkim.domain.is_empty() {
            return Ok(data);
        }
        let from = header_from_domain(&data).unwrap_or_default();
        if from != d.dkim.domain && !from.ends_with(&format!(".{}", d.dkim.domain)) {
            return Ok(data);
        }
        let keys = signing_keys(&self.paths, d, now()).map_err(Failure::temp)?;
        let mut out = Vec::new();
        for (sel, key) in &keys {
            out.extend_from_slice(crate::dkim::sign_with(&data, &d.dkim.domain, sel, &key.into(), now()).map_err(Failure::temp)?.as_bytes());
        }
        out.extend_from_slice(&crate::dkim::crlf(&data));
        Ok(out)
    }

    /// One attempt at `q`'s pending recipients; the message's state saved
    /// (or the message removed when delivered); an audit line.
    pub fn attempt(&self, q: &mut Queued) -> Outcome {
        // what an attempt before could not write comes first, and nothing is sent while the queue takes no writing:
        // who got the mail could not be kept either
        let before = self.unsaved.lock().unwrap_or_else(|p| p.into_inner()).get(&q.id).cloned();
        if let Some((state, how)) = before {
            *q = state;
            let kept = self.keep(q, how);
            match how {
                Keep::Delivered => return Outcome::Delivered,
                Keep::Failed => return Outcome::Failed,
                Keep::Waiting => {}
            }
            if !kept || q.next_attempt > now() {
                return Outcome::Deferred(q.next_attempt.max(now() + 1));
            }
        } else if matches!(self.store.load(&q.id), Ok(None)) {
            return Outcome::Dropped;
        } else if !self.keep(q, Keep::Waiting) {
            // (nothing happened to the message: what is on the disk is right)
            self.unsaved.lock().unwrap_or_else(|p| p.into_inner()).remove(&q.id);
            return Outcome::Deferred(now() + 1);
        }
        if !Delivery::exists(&self.settings.config_file) {
            return self.settle(q, &[], Some(Failure::temp("no delivery is set yet — `aoex mail set delivery`")), Mode::Provider, &[]);
        }
        let d = match Delivery::load(&self.settings.config_file) {
            Ok(d) => d,
            Err(e) => return self.settle(q, &[], Some(Failure::temp(format!("the delivery file: {e}"))), Mode::Direct, &[]),
        };
        let data = match self.store.body(q) {
            Ok(b) => b,
            Err(e) => return self.settle(q, &[], Some(Failure::perm(format!("the message's body is gone: {e}"))), d.mode, &[]),
        };
        let data = match self.prepared(&d, data) {
            Ok(b) => b,
            Err(f) => return self.settle(q, &[], Some(f), d.mode, &[]),
        };
        let pending: Vec<String> = q.pending().into_iter().map(|r| r.addr.clone()).collect();
        let mut results: Vec<(String, RcptResult)> = Vec::new();
        // the recipients nothing was tried for: a rate or a pause holds them, until when
        let mut waits: Vec<(String, u64)> = Vec::new();
        // the recipients that a next hop with DSN took (no "relayed" notice for them)
        let mut dsn_taken: Vec<String> = Vec::new();
        let mut by_way: BTreeMap<Way, Vec<String>> = BTreeMap::new();
        for a in &pending {
            let dom = Addr::parse(a).map(|x| x.domain).unwrap_or_default();
            by_way.entry(way_for(&d, &dom)).or_default().push(a.clone());
        }
        let rule = d.direct.tls(&self.settings);
        let rate = d.direct.rate(&self.settings);
        for (way, rcpts) in by_way {
            let (hosts, then_direct) = match way {
                Way::Direct => (Vec::new(), true),
                Way::Hosts(h, fb) => (h, fb),
            };
            let mut left = rcpts.clone();
            if !hosts.is_empty() {
                let hs: Vec<Smarthost> = hosts.iter().map(|k| k.host()).collect();
                match self.via_providers(&hs, q, &rcpts, &data) {
                    Ok(sent) => {
                        if sent.dsn {
                            dsn_taken.extend(rcpts.iter().cloned());
                        }
                        for (r, res) in rcpts.iter().zip(sent.results) {
                            crate::metrics::GLOBAL.attempt(word_of(&res), "provider", &Addr::parse(r).map(|a| a.domain).unwrap_or_default());
                            results.push((r.clone(), res));
                        }
                        left.clear();
                    }
                    Err(f) if f.permanent || f.unsure || !then_direct => {
                        waits.extend(f.waits.iter().flat_map(|t| rcpts.iter().map(|r| (r.clone(), *t))));
                        for r in &rcpts {
                            crate::metrics::GLOBAL.attempt(if f.permanent { "failed" } else { "deferred" }, "provider", &Addr::parse(r).map(|a| a.domain).unwrap_or_default());
                            results.push((r.clone(), if f.permanent { RcptResult::Permanent(f.why.clone()) } else { RcptResult::Temporary(f.why.clone()) }));
                        }
                        left.clear();
                    }
                    Err(f) => {
                        let line = json!({"at": crate::audit::now(), "action": "fallback-direct", "id": q.id, "domains": q.domains(), "error": redact(&f.why)});
                        crate::audit::log(&line);
                        let _ = crate::audit::append(&self.paths.audit_file(), &line);
                    }
                }
            }
            let mut by_domain: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for a in left {
                by_domain.entry(Addr::parse(&a).map(|x| x.domain).unwrap_or_default()).or_default().push(a);
            }
            for (dom, rcpts) in by_domain {
                let until = self.paused_until(&dom);
                if until > 0 {
                    for r in rcpts {
                        waits.push((r.clone(), until));
                        results.push((r, RcptResult::Temporary(format!("{dom} throttles: paused until {until} (mail.shaping.pause)"))));
                    }
                    continue;
                }
                if let Err(at) = self.take_rate(&dom, rate) {
                    for r in rcpts {
                        waits.push((r.clone(), at));
                        results.push((r, RcptResult::Temporary(format!("the rate for {dom} ({rate} a minute) is used up"))));
                    }
                    continue;
                }
                let r = self.direct(&dom, rule, q, &rcpts, &data);
                let throttled = match &r {
                    Err(f) => !f.permanent && throttling(&f.why),
                    Ok(s) => s.results.iter().any(|x| matches!(x, RcptResult::Temporary(t) if throttling(t))),
                };
                if throttled {
                    self.pause(&dom);
                } else if r.is_ok() {
                    self.unpause(&dom);
                }
                match r {
                    Ok(sent) => {
                        if sent.dsn {
                            dsn_taken.extend(rcpts.iter().cloned());
                        }
                        for (r, res) in rcpts.into_iter().zip(sent.results) {
                            crate::metrics::GLOBAL.attempt(word_of(&res), "direct", &dom);
                            results.push((r, res));
                        }
                    }
                    Err(f) => {
                        for r in rcpts {
                            crate::metrics::GLOBAL.attempt(if f.permanent { "failed" } else { "deferred" }, "direct", &dom);
                            results.push((r, if f.permanent { RcptResult::Permanent(f.why.clone()) } else { RcptResult::Temporary(f.why.clone()) }));
                        }
                    }
                }
            }
        }
        // nothing was tried at all: no attempt is counted, and the message is due when the first may go
        let held = (waits.len() == results.len()).then(|| waits.iter().map(|(_, t)| *t).min()).flatten();
        self.settle_held(q, &results, None, d.mode, &dsn_taken, held)
    }

    /// The smarthosts in order: the first that takes the message; the next
    /// when one does not answer or answers 4xx for the whole message.
    fn via_providers(&self, hosts: &[Smarthost], q: &Queued, rcpts: &[String], data: &[u8]) -> Result<Sent, Failure> {
        let mut last = Failure::temp("mode provider names no smarthost: `aoex mail set delivery --mode provider …`");
        let mut tried = false;
        for (i, p) in hosts.iter().enumerate() {
            if p.rate_per_minute > 0 {
                if let Err(at) = self.take_rate(&format!("smarthost {}", p.at()), p.rate_per_minute) {
                    let why = format!("the rate of the smarthost {} ({} a minute) is used up", p.at(), p.rate_per_minute);
                    last = if tried { Failure::temp(why) } else { Failure::wait(why, at) };
                    continue;
                }
            }
            tried = true;
            match self.via_provider(p, q, rcpts, data) {
                Ok(s) => return Ok(s),
                Err(f) if f.permanent || f.unsure => return Err(f),
                Err(f) => {
                    if i + 1 < hosts.len() {
                        let line = json!({"at": crate::audit::now(), "action": "failover", "id": q.id, "from": p.at(), "to": hosts[i + 1].at(), "error": redact(&f.why)});
                        crate::audit::log(&line);
                        let _ = crate::audit::append(&self.paths.audit_file(), &line);
                    }
                    last = Failure::temp(format!("{}: {}", p.at(), f.why));
                }
            }
        }
        Err(last)
    }

    fn via_provider(&self, p: &Smarthost, q: &Queued, rcpts: &[String], data: &[u8]) -> Result<Sent, Failure> {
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
        let mut x = ext_of(q, rcpts);
        if x.require_tls && tls == Tls::Never {
            return Err(Failure::perm("5.7.30 REQUIRETLS: the smarthost is spoken to without TLS"));
        }
        x.dane = None;
        smtp_client::send_ext(tcp, &s, &x, &q.from, rcpts, data)
    }

    fn direct(&self, domain: &str, rule: TlsRule, q: &Queued, rcpts: &[String], data: &[u8]) -> Result<Sent, Failure> {
        let resolver = self.resolver().map_err(Failure::temp)?;
        let (ex, mx_secure) =
            if self.settings.dane { resolver.exchangers_sec(domain) } else { resolver.exchangers(domain).map(|e| (e, false)) }.map_err(|e| Failure::temp(format!("the MX lookup of {domain}: {e}")))?;
        let mut hosts = match ex {
            Exchangers::None(why) => return Err(Failure::perm(why)),
            Exchangers::Hosts(h) => h,
        };
        let enforce = !q.envelope.tls_optional;
        let sts = if self.settings.mta_sts && enforce { crate::mtasts::policy(&self.paths, &self.settings, &resolver, domain, now()) } else { None };
        let sts_enforce = sts.as_ref().is_some_and(|p| p.mode == "enforce");
        if let Some(p) = sts.as_ref().filter(|_| sts_enforce) {
            hosts.retain(|h| p.allows(h));
            if hosts.is_empty() {
                self.report_tls(domain, sts.as_ref(), None, "", Some("sts-policy-invalid"));
                return Err(Failure::temp(format!("{domain}: no exchanger matches its MTA-STS policy (mx: {})", p.mx.join(", "))));
            }
        }
        let ca = self.settings.extra_ca().map_err(Failure::temp)?;
        let mut last = Failure::temp(format!("{domain}: no exchanger answered"));
        for h in hosts {
            let addrs = resolver.addresses(&h, self.settings.mx_port);
            if addrs.is_empty() {
                last = Failure::temp(format!("{h}: no address"));
                continue;
            }
            let mut x = ext_of(q, rcpts);
            // DANE: the MX answer and the TLSA records validated
            let mut dane = None;
            if self.settings.dane && enforce && mx_secure {
                match resolver.tlsa(&h, self.settings.mx_port) {
                    Ok((recs, true)) => {
                        let u = crate::dane::usable(&recs);
                        if !u.is_empty() {
                            dane = Some(u);
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        last = Failure::temp(format!("{h}: the TLSA lookup failed: {e}"));
                        continue;
                    }
                }
            }
            let sts_testing = sts.as_ref().is_some_and(|p| p.mode == "testing");
            let tls = if dane.is_some() || sts_enforce || sts_testing || q.envelope.require_tls {
                Tls::Required
            } else {
                match rule {
                    TlsRule::Opportunistic => Tls::Opportunistic,
                    TlsRule::Required => Tls::Required,
                }
            };
            if q.envelope.require_tls && dane.is_none() && !sts_enforce {
                return Err(Failure::perm(format!("5.7.30 REQUIRETLS: {domain}'s exchanger is authenticated neither by DANE nor by an MTA-STS policy")));
            }
            let policy = if dane.is_some() {
                "dane"
            } else if sts.is_some() {
                "mta-sts"
            } else {
                "none"
            };
            x.dane = dane.clone();
            let send = |tls: Tls, x: &Ext| -> Result<Sent, Failure> {
                let tcp = smtp_client::connect(&addrs, Duration::from_secs(self.settings.timeout_secs))?;
                let s = Session { helo: &self.settings.helo, host: &h, tls, login: None, timeout: Duration::from_secs(self.settings.timeout_secs), extra_ca: &ca };
                smtp_client::send_ext(tcp, &s, x, &q.from, rcpts, data)
            };
            let is_tls_failure = |f: &Failure| !f.unsure && (f.why.contains("tls") || f.why.contains("TLS") || f.why.contains("DANE"));
            let mut r = send(tls, &x);
            let tls_failed = r.as_ref().err().is_some_and(is_tls_failure);
            if r.is_ok() || tls_failed {
                if tls != Tls::Opportunistic {
                    crate::metrics::GLOBAL.tls(!tls_failed, policy);
                }
                let ftype = r.as_ref().err().filter(|_| tls_failed).map(|f| if dane.is_some() { "tlsa-invalid" } else { crate::tlsrpt::failure_type(&f.why) });
                self.report_tls(domain, sts.as_ref(), dane.as_deref(), &h, ftype);
            }
            if tls_failed && sts_testing && dane.is_none() && !q.envelope.require_tls {
                // MTA-STS testing: the failure reported, the mail delivered as without a policy
                r = send(
                    match rule {
                        TlsRule::Opportunistic => Tls::Opportunistic,
                        TlsRule::Required => Tls::Required,
                    },
                    &x,
                );
            }
            match r {
                Ok(sent) => return Ok(sent),
                Err(f) if f.permanent || f.unsure => return Err(f),
                Err(f) => last = f,
            }
        }
        Err(last)
    }

    /// One session's TLS result for TLS-RPT (when it is on).
    fn report_tls(&self, domain: &str, sts: Option<&crate::mtasts::Policy>, dane: Option<&[crate::dane::Tlsa]>, mx: &str, failure: Option<&str>) {
        if !self.settings.tlsrpt {
            return;
        }
        let (ptype, lines, pats) = match (dane, sts) {
            (Some(t), _) => ("tlsa", t.iter().map(|x| format!("{} {} {} {}", x.usage, x.selector, x.mtype, x.data.iter().map(|b| format!("{b:02x}")).collect::<String>())).collect(), Vec::new()),
            (None, Some(p)) => ("sts", p.lines(), p.mx.clone()),
            _ => ("no-policy-found", Vec::new(), Vec::new()),
        };
        crate::tlsrpt::record(&self.paths, now(), domain, ptype, &lines, &pats, mx, failure);
    }

    /// The results written into the message; the outcome.
    fn settle(&self, q: &mut Queued, results: &[(String, RcptResult)], whole: Option<Failure>, mode: Mode, dsn_taken: &[String]) -> Outcome {
        self.settle_held(q, results, whole, mode, dsn_taken, None)
    }

    /// [`Deliverer::settle`]; `held`: nothing was tried, a rate or a pause holds the message until then.
    fn settle_held(&self, q: &mut Queued, results: &[(String, RcptResult)], whole: Option<Failure>, mode: Mode, dsn_taken: &[String], held: Option<u64>) -> Outcome {
        if held.is_none() {
            q.attempts += 1;
        }
        let before: Vec<RcptState> = q.rcpts.iter().map(|r| r.state).collect();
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
        if expired {
            reason = format!("expired after {} s undelivered: {reason}", self.settings.expiry_secs);
            for r in q.rcpts.iter_mut().filter(|r| r.state == RcptState::Pending) {
                r.state = RcptState::Failed;
                r.error = reason.clone();
            }
        }
        // the sender's notices: the recipients this attempt failed, delivered (relayed) — and a delay once
        let changed =
            |q: &Queued, st: RcptState, want: &str| -> Vec<usize> { (0..q.rcpts.len()).filter(|&i| before[i] == RcptState::Pending && q.rcpts[i].state == st && q.rcpts[i].wants(want)).collect() };
        let failed_now = changed(q, RcptState::Failed, "failure");
        let relayed_now: Vec<usize> = changed(q, RcptState::Sent, "success").into_iter().filter(|&i| !dsn_taken.contains(&q.rcpts[i].addr)).collect();
        let late = !q.delay_notified && pending > 0 && !expired && now().saturating_sub(q.received) >= self.settings.dsn_delay_after;
        let delayed_now: Vec<usize> = if late { (0..q.rcpts.len()).filter(|&i| q.rcpts[i].state == RcptState::Pending && q.rcpts[i].wants("delay")).collect() } else { Vec::new() };
        if late {
            q.delay_notified = true;
        }
        let original = if failed_now.is_empty() && relayed_now.is_empty() && delayed_now.is_empty() { Vec::new() } else { self.store.body(q).unwrap_or_default() };
        for (idx, action) in [(&failed_now, "failed"), (&relayed_now, "relayed"), (&delayed_now, "delayed")] {
            if !idx.is_empty() {
                let rs: Vec<&crate::queue::Rcpt> = idx.iter().map(|&i| &q.rcpts[i]).collect();
                self.notify_sender(q, &rs, action, &original);
            }
        }
        let outcome = if pending == 0 && failed == 0 {
            self.keep(q, Keep::Delivered);
            Outcome::Delivered
        } else if pending == 0 || expired {
            q.last_error = reason.clone();
            self.keep(q, Keep::Failed);
            q.state = State::Failed;
            self.bounce(q, &reason);
            Outcome::Failed
        } else {
            q.state = State::Deferred;
            q.last_error = reason.clone();
            q.next_attempt = held.unwrap_or_else(|| now() + backoff(&self.settings.retry_backoff, q.attempts));
            self.keep(q, Keep::Waiting);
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

    /// A delivery status notification to the envelope sender (never for
    /// the null sender, never when mail.dsn.to-sender is off).
    fn notify_sender(&self, q: &Queued, rcpts: &[&crate::queue::Rcpt], action: &str, original: &[u8]) {
        if !self.settings.dsn_to_sender || q.from.is_empty() || Addr::parse(&q.from).is_err() {
            return;
        }
        let m = crate::dsn::report(q, rcpts, action, &self.settings.helo, original);
        if let Ok(b) = self.store.enqueue("", std::slice::from_ref(&q.from), &m, "relay") {
            self.queued_own.store(true, Ordering::SeqCst);
            let line = json!({"at": crate::audit::now(), "action": "dsn-queued", "dsn": action, "id": b.id, "for": q.id, "recipients": rcpts.len(), "domains": b.domains()});
            crate::audit::log(&line);
            let _ = crate::audit::append(&self.paths.audit_file(), &line);
        }
    }

    /// The bounce notice of a failed message (to `mail.bounce.to`; never
    /// for a bounce itself, never when no address is set).
    fn bounce(&self, q: &Queued, reason: &str) {
        if self.settings.bounce_to.is_empty() || q.from.is_empty() {
            return;
        }
        let Ok(to) = Addr::parse(&self.settings.bounce_to) else { return };
        let body = format!(
            "From: AO mail relay <mailer-daemon@{helo}>\r\nTo: {to}\r\nSubject: Undelivered mail {id}\r\nDate: {date}\r\nAuto-Submitted: auto-replied\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nThe relay on {helo} could not deliver message {id}.\r\nSender domain: {from}\r\nRecipient domains: {doms}\r\nAttempts: {n}\r\nReason: {reason}\r\n\r\n`aoex mail show queue --state failed` lists it; `aoex mail rerun message --id {id}` tries it again.\r\n",
            helo = self.settings.helo,
            to = to.full(),
            id = q.id,
            date = crate::smtp_server::rfc5322_date(),
            from = q.from_domain(),
            doms = q.domains().join(", "),
            n = q.attempts,
        );
        if let Ok(b) = self.store.enqueue("", &[to.full()], body.as_bytes(), "relay") {
            self.queued_own.store(true, Ordering::SeqCst);
            let line = json!({"at": crate::audit::now(), "action": "bounce-queued", "id": b.id, "for": q.id, "domains": b.domains()});
            crate::audit::log(&line);
            let _ = crate::audit::append(&self.paths.audit_file(), &line);
        }
    }

    /// The TLS reports of the days that are over, at most once an hour.
    fn tls_reports(&self) {
        if !self.settings.tlsrpt {
            return;
        }
        {
            let mut at = self.reports_at.lock().unwrap_or_else(|p| p.into_inner());
            if now() < *at + 3600 {
                return;
            }
            *at = now();
        }
        if let Ok(r) = self.resolver() {
            let from = format!("noreply@{}", self.settings.helo);
            crate::tlsrpt::send_due(&self.paths, &self.settings, &r, &from, now());
        }
    }

    /// An envelope that does not read is an audit line, once: its mail is delivered by nobody.
    fn tell_unread(&self, bad: Vec<(PathBuf, String)>) {
        let mut told = self.unread.lock().unwrap_or_else(|p| p.into_inner());
        told.retain(|p| bad.iter().any(|(b, _)| b == p));
        for (p, e) in bad {
            if told.insert(p.clone()) {
                let line = json!({"at": crate::audit::now(), "action": "queue-file-unreadable", "file": p.file_name().and_then(|n| n.to_str()), "error": e});
                crate::audit::log(&line);
                let _ = crate::audit::append(&self.paths.audit_file(), &line);
            }
        }
    }

    /// Every message due now, once; the number tried.
    pub fn run_once(&self) -> usize {
        self.tls_reports();
        let (all, bad) = match self.store.scan() {
            Ok(x) => x,
            Err(e) => {
                crate::audit::log(&json!({"at": crate::audit::now(), "action": "queue-not-read", "error": e.to_string()}));
                return 0;
            }
        };
        self.tell_unread(bad);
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
            if self.queued_own.swap(false, Ordering::SeqCst) {
                continue; // a DSN or a bounce notice just queued goes out now, not at the next tick
            }
            let _ = wake.recv_timeout(tick);
            while wake.try_recv().is_ok() {}
        }
    }
}

fn word_of(r: &RcptResult) -> &'static str {
    match r {
        RcptResult::Accepted => "delivered",
        RcptResult::Temporary(_) => "deferred",
        RcptResult::Permanent(_) => "failed",
    }
}
