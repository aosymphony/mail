//! THE HEALTH CONTRACT of the relay (`aoex mail serve`, the unit ao-mail):
//! `/health/live`, `/health/ready` and `/health` in application/health+json
//! (fndn-health) on a listener of its own — the submission port speaks
//! SMTP, not HTTP.
//!
//! THE SETTING `mail.health.listen` (AO_MAIL_HEALTH_LISTEN): the address,
//! default 127.0.0.1:7474; `off` switches it off. An address already taken
//! is said once and the relay runs on.
//!
//! What it declares:
//! - `process:uptime` (live, the registry's own);
//! - `queue:writable` (ready) — a write to the queue directory;
//! - `submission:ehlo` (ready) — the relay's own listener greets and
//!   answers EHLO (the path every sender takes);
//! - `queue:oldest` (dependencies) — warn when a message has waited longer
//!   than an hour or a message failed; the value is the messages queued;
//! - `delivery:provider` (dependencies, optional) — in provider mode the
//!   smarthost greets and answers EHLO (TLS from the first byte: not asked).
//!
//! Beside the contract, `GET /metrics` on the same listener: the delivery
//! metrics in the Prometheus text format (obsv and moni scrape it).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use fndn_health::{Check, Observation, Probe, Registry, Scope};

use crate::config::{Delivery, Mode, Settings};
use crate::queue::{now, State, Store};

/// The setting's environment key.
pub const LISTEN_SETTING: &str = "AO_MAIL_HEALTH_LISTEN";

/// The answer of the submission check.
pub fn ehlo_observation(answer: Result<String, String>) -> Observation {
    match answer {
        Ok(_) => Observation::pass(),
        Err(e) => Observation::fail(format!("the submission listener does not answer EHLO: {e}")),
    }
}

/// The answer of the queue's age check: (queued, oldest waiting seconds, failed).
pub fn oldest_observation(answer: Result<(usize, u64, usize), String>) -> Observation {
    match answer {
        Err(e) => Observation::fail(format!("the queue cannot be read: {e}")),
        Ok((n, age, failed)) if age > 3600 => Observation::warn(format!("a message has waited {age} s (failed: {failed}) — `aoex mail show queue`")).value(n as u64, "messages"),
        Ok((n, _, failed)) if failed > 0 => Observation::warn(format!("{failed} message(s) failed — `aoex mail show queue --state failed`")).value(n as u64, "messages"),
        Ok((n, _, _)) => Observation::pass().value(n as u64, "messages"),
    }
}

/// The answer of the smarthost check (`None` = not in provider mode).
pub fn provider_observation(answer: Option<Result<String, String>>) -> Observation {
    match answer {
        None => Observation::pass().output("direct delivery: no smarthost"),
        Some(Ok(_)) => Observation::pass(),
        Some(Err(e)) => Observation::fail(format!("the provider's smarthost does not answer: {e}")),
    }
}

/// The queue's numbers: queued, the oldest waiting message's age, failed.
pub fn queue_numbers(store: &Store) -> Result<(usize, u64, usize), String> {
    let (all, bad) = store.scan().map_err(|e| e.to_string())?;
    if let Some((p, e)) = bad.first() {
        return Err(format!("{} message(s) of the queue do not read, nobody delivers them: {}: {e}", bad.len(), p.display()));
    }
    let t = now();
    let waiting: Vec<_> = all.iter().filter(|q| q.state != State::Failed).collect();
    let oldest = waiting.iter().map(|q| t.saturating_sub(q.received)).max().unwrap_or(0);
    Ok((waiting.len(), oldest, all.len() - waiting.len()))
}

/// The relay's registry.
pub fn registry(settings: Settings, store: Store) -> Registry {
    let submit = settings.submit_addr();
    let helo = settings.helo.clone();
    let queue_dir: PathBuf = store.queue.clone();
    let cfg = settings.config_file.clone();
    let probe_helo = helo.clone();
    Registry::new("ao-mail")
        .release(env!("CARGO_PKG_VERSION"))
        .description("AO's local mail relay (aoex mail serve)")
        .with(fndn_health::checks::dir_writable("queue", queue_dir))
        .with(
            Check::new("submission:ehlo", submit.clone(), Probe::Request, Scope::Ready, move || {
                let addrs: Vec<std::net::SocketAddr> = submit.parse().into_iter().collect();
                ehlo_observation(crate::smtp_client::probe(&addrs, &helo, Duration::from_secs(3)))
            })
            .component_type("component"),
        )
        .with(Check::new("queue:oldest", "queue", Probe::Query, Scope::Dependency, move || oldest_observation(queue_numbers(&store))).component_type("datastore"))
        .with(
            Check::new("delivery:provider", "smarthost", Probe::Request, Scope::Dependency, move || {
                let d = Delivery::load(&cfg).ok();
                let answer = d.filter(|d| d.mode == Mode::Provider).and_then(|d| d.provider).map(|p| {
                    if p.ssl {
                        return Ok("TLS from the first byte: not asked".to_string());
                    }
                    use std::net::ToSocketAddrs;
                    let addrs: Vec<_> = (p.host.as_str(), p.port).to_socket_addrs().map(|a| a.collect()).unwrap_or_default();
                    crate::smtp_client::probe(&addrs, &probe_helo, Duration::from_secs(4))
                });
                provider_observation(answer)
            })
            .component_type("component")
            .optional(),
        )
}

/// A plain-HTTP GET of a health answer (`show status` asks the daemon):
/// its code and body.
pub fn http_get(url: &str, timeout: Duration) -> Result<(u16, String), String> {
    fndn_health::checks::http_get(url, timeout).map(|a| (a.code, a.body))
}

/// The queue's numbers as the metrics say them: queued, deferred, failed, the oldest waiting age.
pub fn queue_gauges(store: &Store) -> Option<(usize, usize, usize, u64)> {
    let all = store.list().ok()?;
    let t = now();
    let n = |s: State| all.iter().filter(|q| q.state == s).count();
    let oldest = all.iter().filter(|q| q.state != State::Failed).map(|q| t.saturating_sub(q.received)).max().unwrap_or(0);
    Some((n(State::Queued), n(State::Deferred), n(State::Failed), oldest))
}

/// The further path of the health listener: `GET /metrics` — the delivery
/// metrics in the Prometheus text format ([`crate::metrics`]).
pub fn metrics_path(store: Store) -> fndn_health::listener::Extra {
    Arc::new(move |method: &str, path: &str| match (method, path.split('?').next().unwrap_or("")) {
        ("GET" | "HEAD", "/metrics") => Some(fndn_health::listener::Answer {
            code: 200,
            content_type: "text/plain; version=0.0.4; charset=utf-8".into(),
            body: crate::metrics::GLOBAL.render(queue_gauges(&store)),
        }),
        _ => None,
    })
}

/// Starts the listener when the setting (or the default) names an address:
/// the health contract and `/metrics`.
pub fn start(settings: &Settings, reg: Registry, store: Store) {
    let Some(addr) = settings.health_listen.clone() else { return };
    let bound = std::net::TcpListener::bind(&addr).and_then(|l| fndn_health::listener::spawn_on_with(l, Arc::new(reg), metrics_path(store)));
    match bound {
        Ok(h) => eprintln!("aoex-mail serve: health on http://{0}/health, metrics on http://{0}/metrics (mail.health.listen)", h.addr),
        Err(e) => eprintln!("aoex-mail serve: no health listener on {addr}: {e} (mail.health.listen; the relay runs on)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fndn_health::{Level, Status};

    fn settings(d: &std::path::Path, submit: &str) -> Settings {
        let paths = crate::config::Paths { home: d.join("h"), data: d.join("d") };
        let s = submit.to_string();
        Settings::load(&paths, &move |k| (k == "AO_MAIL_SUBMIT_LISTEN").then(|| s.clone())).unwrap()
    }

    #[test]
    fn a_listener_that_does_not_answer_fails_readiness_with_the_reason() {
        let d = tempfile::tempdir().unwrap();
        let s = settings(d.path(), "127.0.0.1:9");
        let paths = crate::config::Paths { home: d.path().join("h"), data: d.path().join("d") };
        std::fs::create_dir_all(paths.queue_dir()).unwrap();
        let r = registry(s, Store::new(&paths));
        let ready = r.render(Level::Ready);
        assert_eq!(ready.code, 503);
        assert!(ready.body.contains("does not answer EHLO"), "{}", ready.body);
        assert_eq!(r.render(Level::Live).code, 200, "liveness asks nothing");
    }

    #[test]
    fn the_queue_and_the_provider_answers() {
        assert_eq!(oldest_observation(Ok((2, 30, 0))).status, Status::Pass);
        assert_eq!(oldest_observation(Ok((2, 7200, 0))).status, Status::Warn);
        assert_eq!(oldest_observation(Ok((0, 0, 1))).status, Status::Warn);
        assert_eq!(oldest_observation(Err("denied".into())).status, Status::Fail);
        assert_eq!(provider_observation(None).status, Status::Pass);
        assert_eq!(provider_observation(Some(Err("refused".into()))).status, Status::Fail);
        assert_eq!(ehlo_observation(Ok("250 x".into())).status, Status::Pass);
        assert_eq!(ehlo_observation(Err("x".into())).status, Status::Fail);
    }

    #[test]
    fn the_metrics_path_answers_beside_the_contract() {
        let d = tempfile::tempdir().unwrap();
        let paths = crate::config::Paths { home: d.path().join("h"), data: d.path().join("d") };
        let store = Store::new(&paths);
        store.enqueue("a@example.org", &["b@example.net".into()], b"x", "cli").unwrap();
        let a = metrics_path(store)("GET", "/metrics?x").unwrap();
        assert_eq!(a.code, 200);
        assert!(a.body.contains("ao_mail_queue_messages{state=\"queued\"} 1"), "{}", a.body);
        assert!(metrics_path(Store::new(&paths))("GET", "/health").is_none());
    }

    #[test]
    fn an_answering_listener_passes_readiness() {
        let d = tempfile::tempdir().unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap().to_string();
        let paths = crate::config::Paths { home: d.path().join("h"), data: d.path().join("d") };
        std::fs::create_dir_all(paths.queue_dir()).unwrap();
        let s = settings(d.path(), &a);
        let (tx, _rx) = std::sync::mpsc::channel();
        let ctx = Arc::new(crate::smtp_server::Ctx { settings: s.clone(), store: Store::new(&paths), audit: paths.audit_file(), wake: std::sync::Mutex::new(tx), sessions: Default::default() });
        std::thread::spawn(move || crate::smtp_server::serve(l, ctx));
        let r = registry(s, Store::new(&paths)).evaluate(Level::Full);
        assert_eq!(r.status, Status::Pass, "{r:?}");
    }
}
