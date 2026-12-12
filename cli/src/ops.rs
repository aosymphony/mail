//! The commands' work: the estate's paths and settings, the delivery file,
//! the queue, the test mail, the DNS records, the daemon — and what each says.

use std::process::ExitCode;
use std::time::Duration;

use mail_core::addr::Addr;
use mail_core::config::{profile, Delivery, Direct, Dkim, Mode, Paths, Settings, Smarthost, TlsRule};
use mail_core::deliver::{key_path, Deliverer};
use mail_core::keystore::{self, KeyStore, Placed};
use mail_core::queue::{now, Queued, RcptState, State, Store};
use serde_json::{json, Value};

use crate::{ModeArg, Output, StateArg, TlsArg, ViaArg, MESSAGES};

/// A failure: its exit code and its catalog message.
pub struct Fail(pub u8, pub String);

/// The catalog's text of message `n`, `{name}` filled from `args`.
pub fn msg(n: u32, args: &[(&str, &str)]) -> String {
    match u16::try_from(n).ok().and_then(|n| msgh_lib::Catalog::from_yaml(MESSAGES).ok()?.render(n, args).ok()) {
        Some((id, text)) => format!("{id} {text}"),
        None => format!("MAIL{n:04}E (no text)"),
    }
}

fn fail(code: u8, n: u32, args: &[(&str, &str)]) -> Fail {
    Fail(code, msg(n, args))
}

/// The estate: its paths and the family's settings.
pub struct Env {
    pub paths: Paths,
    pub settings: Settings,
}

impl Env {
    pub fn here() -> Result<Env, Fail> {
        let home = command_spec::access_token::ao_home(&|k| std::env::var(k).ok());
        let data = command_spec::access_token::ao_data_here();
        let paths = Paths { home, data };
        let settings = Settings::load(&paths, &|k| std::env::var(k).ok()).map_err(|e| fail(3, 1001, &[("reason", &e)]))?;
        Ok(Env { paths, settings })
    }

    fn delivery(&self) -> Result<Delivery, Fail> {
        Delivery::load(&self.settings.config_file).map_err(|e| fail(3, 1001, &[("reason", &e)]))
    }

    fn audit(&self, v: Value) {
        let _ = mail_core::audit::append(&self.paths.audit_file(), &v);
    }
}

/// Writes `v` (json, yaml) or `text`.
fn out(output: Output, v: &Value, text: &str) {
    match output {
        Output::Json => println!("{}", serde_json::to_string_pretty(v).unwrap_or_default()),
        Output::Yaml => print!("{}", serde_yaml::to_string(v).unwrap_or_default()),
        Output::Text => {
            if !text.is_empty() {
                println!("{text}");
            }
        }
    }
}

/// The parameters of `set delivery`.
pub struct SetDelivery {
    pub mode: ModeArg,
    pub provider: String,
    pub host: String,
    pub port: u16,
    pub starttls: bool,
    pub ssl: bool,
    pub smtp_user: String,
    pub password_ref: String,
    pub tls: TlsArg,
    pub rate_per_domain: u32,
    pub dkim_domain: String,
    pub dkim_selector: String,
    pub dkim_key_ref: String,
}

/// The delivery as JSON (references only, never a value).
fn delivery_json(env: &Env, d: &Delivery) -> Value {
    let mut v = json!({
        "file": env.settings.config_file.display().to_string(),
        "written": Delivery::exists(&env.settings.config_file),
        "mode": d.mode.word(),
        "direct": {"tls": d.direct.tls(&env.settings).word(), "tls_from": if d.direct.tls.is_some() { "delivery file" } else { "setting mail.direct.tls" }, "rate_per_domain": d.direct.rate(&env.settings), "rate_from": if d.direct.rate_per_domain.is_some() { "delivery file" } else { "setting mail.direct.rate-per-domain" }, "mx_port": env.settings.mx_port},
        "dkim": {"domain": d.dkim.domain, "selector": d.dkim.selector, "key": dkim_key_where(env, d)},
        "submit": env.settings.submit_addr(),
        "helo": env.settings.helo,
    });
    if let Some(p) = &d.provider {
        v["provider"] = json!({"name": p.name, "host": p.host, "port": p.port, "starttls": p.starttls, "ssl": p.ssl, "smtp_user": p.smtp_user, "password_ref": p.password_ref});
    }
    v
}

fn dkim_key_where(env: &Env, d: &Delivery) -> String {
    if d.dkim.domain.is_empty() {
        String::new()
    } else if !d.dkim.key_ref.is_empty() {
        d.dkim.key_ref.clone()
    } else {
        key_path(&env.paths, &d.dkim.domain, &d.dkim.selector).display().to_string()
    }
}

fn delivery_text(env: &Env, d: &Delivery) -> String {
    let mut t = vec![format!("delivery   {}{}", d.mode.word(), if Delivery::exists(&env.settings.config_file) { "" } else { " (no delivery set yet: nothing leaves until `aoex mail set delivery`)" })];
    match (&d.mode, &d.provider) {
        (Mode::Provider, Some(p)) => {
            t.push(format!(
                "provider   {} — {}:{} {}",
                if p.name.is_empty() { "smtp" } else { &p.name },
                p.host,
                p.port,
                if p.ssl {
                    "TLS from the first byte"
                } else if p.starttls {
                    "STARTTLS (verified)"
                } else {
                    "no TLS"
                }
            ));
            t.push(format!(
                "login      {}",
                if p.smtp_user.is_empty() { "none".to_string() } else { format!("{} — password {}", p.smtp_user, if p.password_ref.is_empty() { "none" } else { &p.password_ref }) }
            ));
        }
        _ => t.push(format!("direct     MX lookup, port {}, TLS {}, {} a minute per recipient domain", env.settings.mx_port, d.direct.tls(&env.settings).word(), d.direct.rate(&env.settings))),
    }
    t.push(if d.dkim.domain.is_empty() { "dkim       none (no signature)".to_string() } else { format!("dkim       d={} s={} — key {}", d.dkim.domain, d.dkim.selector, dkim_key_where(env, d)) });
    t.push(format!("submit     {} (from {})", env.settings.submit_addr(), env.settings.allow.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ")));
    t.join("\n")
}

pub fn set_delivery(env: &Env, a: SetDelivery, dry_run: bool, output: Output) -> Result<ExitCode, Fail> {
    let refuse = |r: &str| fail(3, 1002, &[("reason", r)]);
    let mode = match a.mode {
        ModeArg::Direct => Mode::Direct,
        ModeArg::Provider => Mode::Provider,
    };
    let provider = if mode == Mode::Provider {
        let name = if a.provider.is_empty() { "smtp".to_string() } else { a.provider.clone() };
        let (host, port, starttls) = match (name.as_str(), profile(&name)) {
            ("smtp", _) => (a.host.clone(), a.port, a.starttls),
            (_, Some((h, p, s, _))) => (if a.host.is_empty() { h.to_string() } else { a.host.clone() }, if a.port == 0 { p } else { a.port }, s && a.starttls),
            (other, None) => return Err(refuse(&format!("--provider {other}: a profile is mailersend, or smtp for any SMTP server"))),
        };
        if host.is_empty() {
            return Err(refuse("--provider smtp needs --host (the smarthost)"));
        }
        let port = if port == 0 {
            if a.ssl {
                465
            } else {
                587
            }
        } else {
            port
        };
        Some(Smarthost { name, host, port, starttls: starttls && !a.ssl, ssl: a.ssl, smtp_user: a.smtp_user.clone(), password_ref: a.password_ref.clone() })
    } else {
        if !a.host.is_empty() || !a.smtp_user.is_empty() || !a.password_ref.is_empty() || !a.provider.is_empty() {
            return Err(refuse("--provider, --host, --smtp-user and --password-ref are provider mode's (--mode provider)"));
        }
        None
    };
    if !a.password_ref.is_empty() && !fndn_prim::secret::is_safe_ref(&a.password_ref) {
        return Err(refuse("--password-ref: the password is named by a safe:// reference only (safe://<store>/<path>#<key>) — never a value"));
    }
    if !a.dkim_key_ref.is_empty() {
        fndn_prim::secret::SecretRef::parse(&a.dkim_key_ref).map_err(|e| refuse(&format!("--dkim-key-ref: {e}")))?;
    }
    let tls = match a.tls {
        TlsArg::Setting => None,
        TlsArg::Opportunistic => Some(TlsRule::Opportunistic),
        TlsArg::Required => Some(TlsRule::Required),
    };
    let selector = if a.dkim_selector.is_empty() && !a.dkim_domain.is_empty() { env.settings.dkim_selector.clone() } else { a.dkim_selector.clone() };
    let d = Delivery {
        mode,
        provider,
        direct: Direct { tls, rate_per_domain: (a.rate_per_domain > 0).then_some(a.rate_per_domain) },
        dkim: Dkim { domain: a.dkim_domain.to_ascii_lowercase(), selector, key_ref: a.dkim_key_ref.clone() },
    };
    d.check().map_err(|e| refuse(&e))?;
    let mut d = d;
    let place_key = !d.dkim.domain.is_empty() && d.dkim.key_ref.is_empty();
    if dry_run {
        let would = place_key.then(|| mail_core::config::dkim_safe_ref(&env.settings.dkim_store, &d.dkim.domain, &d.dkim.selector));
        let v = json!({"dry_run": true, "would_set": delivery_json(env, &d), "would_store_key": would});
        let text = format!(
            "{}\n{}{}",
            msg(8120, &[("command", "set delivery"), ("summary", &format!("the delivery file {} would say", env.settings.config_file.display()))]),
            delivery_text(env, &d),
            match &would {
                Some(r) => format!("\nthe DKIM key would be kept in safe at {r} (generated unless it is there; a file under {} only when safe is unavailable)", env.paths.dkim_dir().display()),
                None => String::new(),
            }
        );
        out(output, &v, &text);
        return Ok(ExitCode::SUCCESS);
    }
    let mut key_note = Value::Null;
    if place_key {
        match keystore::place(&env.paths, &env.settings, &d.dkim.domain, &d.dkim.selector).map_err(|e| refuse(&e))? {
            Placed::InSafe(r) => {
                d.dkim.key_ref = r.clone();
                key_note = json!({"store": "safe", "ref": r, "generated": false});
            }
            Placed::StoredInSafe { reference, generated, moved_file } => {
                d.dkim.key_ref = reference.clone();
                key_note = json!({"store": "safe", "ref": reference, "generated": generated, "moved_from_file": moved_file});
            }
            Placed::InFile { path, generated, why } => {
                eprintln!("{}", msg(1014, &[("path", &path.display().to_string()), ("reason", &mail_core::addr::redact(&why))]));
                key_note = json!({"store": "file", "path": path.display().to_string(), "generated": generated});
            }
        }
    }
    mail_core::deliver::dkim_key(&env.paths, &d).map_err(|e| refuse(&e))?;
    d.save(&env.settings.config_file).map_err(|e| refuse(&e))?;
    env.audit(json!({"at": mail_core::audit::now(), "by": mail_core::audit::account(), "action": "delivery-set", "mode": d.mode.word(), "provider": d.provider.as_ref().map(|p| p.host.clone()), "dkim": d.dkim.domain, "key": key_note.get("store").cloned().unwrap_or(Value::Null), "key_generated": key_note.get("generated").cloned().unwrap_or(Value::Bool(false))}));
    if d.mode == Mode::Direct {
        let missing: Vec<String> = mail_core::prereq::direct(&env.paths, &env.settings, &d, true).into_iter().filter(|c| !c.ok).map(|c| format!("{}: {}", c.name, c.said)).collect();
        if !missing.is_empty() {
            eprintln!("{}", msg(1015, &[("missing", &missing.join("; "))]));
        }
    }
    let text = format!("{}\n{}", msg(1003, &[("mode", d.mode.word())]), delivery_text(env, &d));
    let mut v = delivery_json(env, &d);
    v["key_placed"] = key_note;
    out(output, &v, &text);
    Ok(ExitCode::SUCCESS)
}

pub fn show_delivery(env: &Env, output: Output) -> Result<ExitCode, Fail> {
    let d = env.delivery()?;
    out(output, &delivery_json(env, &d), &delivery_text(env, &d));
    Ok(ExitCode::SUCCESS)
}

fn age(secs: u64) -> String {
    match secs {
        s if s < 120 => format!("{s}s"),
        s if s < 7200 => format!("{}m", s / 60),
        s if s < 172_800 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}

fn queued_json(q: &Queued) -> Value {
    json!({
        "id": q.id, "state": q.state.word(), "received": q.received, "age_secs": now().saturating_sub(q.received),
        "attempts": q.attempts, "next_attempt": q.next_attempt, "size": q.size, "client": q.client,
        "from_domain": q.from_domain(), "domains": q.domains(),
        "recipients": q.rcpts.len(),
        "sent": q.rcpts.iter().filter(|r| r.state == RcptState::Sent).count(),
        "failed": q.rcpts.iter().filter(|r| r.state == RcptState::Failed).count(),
        "last_error": q.last_error,
    })
}

pub fn show_queue(env: &Env, state: StateArg, output: Output) -> Result<ExitCode, Fail> {
    let all = Store::new(&env.paths).list().map_err(|e| fail(3, 1004, &[("reason", &e.to_string())]))?;
    let keep = |q: &&Queued| match state {
        StateArg::All => true,
        StateArg::Queued => q.state == State::Queued,
        StateArg::Deferred => q.state == State::Deferred,
        StateArg::Failed => q.state == State::Failed,
    };
    let shown: Vec<&Queued> = all.iter().filter(keep).collect();
    let v = json!({"messages": shown.iter().map(|q| queued_json(q)).collect::<Vec<_>>(), "count": shown.len()});
    let mut t = vec![format!("{:<24} {:<9} {:>5} {:>8} {:<10} {:<30} {}", "ID", "STATE", "AGE", "ATTEMPTS", "NEXT", "TO", "LAST ANSWER")];
    let n = now();
    for q in &shown {
        let next = match q.state {
            State::Failed => "—".to_string(),
            _ if q.next_attempt <= n => "now".to_string(),
            _ => format!("in {}", age(q.next_attempt - n)),
        };
        let to = q.domains().iter().map(|d| format!("…@{d}")).collect::<Vec<_>>().join(",");
        t.push(format!("{:<24} {:<9} {:>5} {:>8} {:<10} {:<30} {}", q.id, q.state.word(), age(n.saturating_sub(q.received)), q.attempts, next, to, q.last_error.chars().take(100).collect::<String>()));
    }
    if shown.is_empty() {
        t = vec!["the queue is empty".into()];
    }
    out(output, &v, &t.join("\n"));
    Ok(ExitCode::SUCCESS)
}

fn needed(env: &Env, domain: &str) -> Result<Vec<mail_core::records::Needed>, Fail> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    mail_core::addr::check_domain(&domain).map_err(|e| fail(3, 1009, &[("reason", &e)]))?;
    let d = env.delivery()?;
    let rec = match mail_core::deliver::dkim_key(&env.paths, &d) {
        Ok(Some(k)) if d.dkim.domain == domain => Some(mail_core::dkim::record(&k).map_err(|e| fail(3, 1009, &[("reason", &e)]))?),
        Ok(_) => None,
        Err(e) if d.dkim.domain == domain => return Err(fail(3, 1009, &[("reason", &e)])),
        Err(_) => None,
    };
    let mut n = mail_core::records::needed(&domain, &d, &env.settings, rec);
    if let Ok(r) = mail_core::dns::Resolver::new(&env.settings.resolver, Duration::from_secs(5)) {
        mail_core::records::check(&mut n, &r);
    }
    Ok(n)
}

fn records_text(n: &[mail_core::records::Needed]) -> String {
    let mut t = vec![format!("{:<14} {:<36} {:<6} {:<8} VALUE", "RECORD", "NAME", "TYPE", "STATE")];
    for r in n {
        let v = if r.value.is_empty() {
            format!("({})", r.why)
        } else if r.value.len() > 90 {
            format!("{}…", &r.value[..90])
        } else {
            r.value.clone()
        };
        t.push(format!("{:<14} {:<36} {:<6} {:<8} {}", r.kind, r.name, r.rtype, r.state, v));
        for p in r.published.iter().filter(|_| r.state == "differs") {
            t.push(format!("{:<14} {:<36} {:<6} {:<8} published: {p}", "", "", "", ""));
        }
    }
    t.join("\n")
}

pub fn show_dns(env: &Env, domain: &str, output: Output) -> Result<ExitCode, Fail> {
    let n = needed(env, domain)?;
    out(output, &json!({"domain": domain, "records": n}), &records_text(&n));
    Ok(ExitCode::SUCCESS)
}

pub fn apply_dns(env: &Env, domain: &str, zone: &str, approval: &str, dry_run: bool, output: Output) -> Result<ExitCode, Fail> {
    let n = needed(env, domain)?;
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let zone = if zone.is_empty() { domain.clone() } else { zone.trim_end_matches('.').to_ascii_lowercase() };
    let aoex = std::env::var("AO_MAIL_DNSM_AOEX").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| "aoex".into());
    let mut done = Vec::new();
    let mut bad = 0;
    for r in &n {
        let row = |what: &str, detail: &str| json!({"kind": r.kind, "name": r.name, "value": r.value, "state": r.state, "action": what, "detail": detail});
        if !r.writable || r.value.is_empty() {
            done.push(row("by hand", &r.why));
            continue;
        }
        match r.state.as_str() {
            "present" => done.push(row("present", "")),
            "differs" => {
                eprintln!(
                    "{}",
                    msg(1011, &[("name", &r.name), ("what", "publishes another value — replace it through dnsm (`aoex dnsm delete record`, then `aoex dnsm create record`); not written beside it")])
                );
                done.push(row("differs: not written", ""));
            }
            _ => {
                let mut cmd = std::process::Command::new(&aoex);
                cmd.args(["dnsm", "create", "record", "--zone", &zone, "--name", &format!("{}.", r.name), "--type", "TXT", "--value", &r.value, "--dry-run", if dry_run { "true" } else { "false" }]);
                if !approval.is_empty() {
                    cmd.args(["--changes-approval", approval]);
                }
                match cmd.output() {
                    Ok(o) if o.status.success() => done.push(row(if dry_run { "would add" } else { "added" }, String::from_utf8_lossy(&o.stdout).trim())),
                    Ok(o) => {
                        bad += 1;
                        let e = String::from_utf8_lossy(&o.stderr).trim().to_string();
                        eprintln!("{}", msg(1011, &[("name", &r.name), ("what", &format!("dnsm did not add it: {e}"))]));
                        done.push(row("refused by dnsm", &e));
                    }
                    Err(e) => {
                        bad += 1;
                        done.push(row("dnsm not run", &e.to_string()));
                        eprintln!("{}", msg(1011, &[("name", &r.name), ("what", &format!("dnsm could not be run ({aoex}): {e}"))]));
                    }
                }
            }
        }
    }
    if !dry_run {
        env.audit(json!({"at": mail_core::audit::now(), "by": mail_core::audit::account(), "action": "dns-applied", "domain": domain, "zone": zone, "added": done.iter().filter(|d| d["action"] == "added").count(), "refused": bad}));
    }
    let mut t =
        vec![if dry_run { msg(8120, &[("command", "apply dns"), ("summary", "the records dnsm would add (its own dry run)")]) } else { format!("apply dns {domain}: through dnsm, zone {zone}") }];
    for d in &done {
        t.push(format!("{:<14} {:<36} {}", d["kind"].as_str().unwrap_or(""), d["name"].as_str().unwrap_or(""), d["action"].as_str().unwrap_or("")));
    }
    out(output, &json!({"domain": domain, "zone": zone, "dry_run": dry_run, "records": done}), &t.join("\n"));
    Ok(if bad > 0 { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

/// The relay as `show status` says it: RUNNING when its submission listener
/// answers, READY when it runs and its health listener (when one is set) answers 200.
struct Relay {
    running: bool,
    ready: bool,
}

impl Relay {
    fn of(answers: bool, health: Option<&Value>) -> Relay {
        Relay { running: answers, ready: answers && health.is_none_or(|h| h["code"] == 200) }
    }
}

/// Direct delivery is ready when every prerequisite was checked and holds (none checked: not ready).
fn direct_ready(checks: &[mail_core::prereq::Check]) -> bool {
    !checks.is_empty() && checks.iter().all(|c| c.ok)
}

pub fn show_status(env: &Env, output: Output) -> Result<ExitCode, Fail> {
    let d = Delivery::load(&env.settings.config_file);
    let store = Store::new(&env.paths);
    let all = store.list().unwrap_or_default();
    let count = |s: State| all.iter().filter(|q| q.state == s).count();
    let health = env.settings.health_listen.as_ref().map(|a| {
        let url = format!("http://{a}/health");
        match fndn_health_get(&url) {
            Ok((code, body)) => json!({"url": url, "code": code, "status": serde_json::from_str::<Value>(&body).ok().and_then(|v| v.get("status").cloned()).unwrap_or(Value::Null)}),
            Err(e) => json!({"url": url, "code": 0, "status": "no answer", "error": e}),
        }
    });
    let submit = env.settings.submit_addr();
    let addrs: Vec<std::net::SocketAddr> = submit.parse().into_iter().collect();
    let listening = mail_core::smtp_client::probe(&addrs, &env.settings.helo, Duration::from_secs(3));
    let state: Value = std::fs::read(env.paths.state_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
    let relay = Relay::of(listening.is_ok(), health.as_ref());
    let set = Delivery::exists(&env.settings.config_file);
    let checks = d.as_ref().map(|d| mail_core::prereq::direct(&env.paths, &env.settings, d, false)).unwrap_or_default();
    let direct_is_ready = direct_ready(&checks);
    let key = d.as_ref().map(|d| KeyStore::of(&env.paths, d)).unwrap_or(KeyStore::None);
    let key_v = match &key {
        KeyStore::None => json!({"store": "none"}),
        KeyStore::Safe(r) => {
            json!({"store": "safe", "ref": r, "resolves": keystore::resolves(r, "mail show status").map_err(|e| mail_core::addr::redact(&e)).err().map_or(Value::Bool(true), Value::String)})
        }
        KeyStore::File(p) => json!({"store": "file", "path": p.display().to_string(), "note": "safe was unavailable when the key was made — `aoex mail set delivery` again moves it into safe"}),
    };
    let v = json!({
        "running": relay.running,
        "ready": relay.ready,
        "submit": submit,
        "submit_answer": listening.clone().unwrap_or_else(|e| e),
        "health": health,
        "mode": d.as_ref().map(|d| d.mode.word()).unwrap_or("broken"),
        "delivery_error": d.as_ref().err(),
        "queue": {"queued": count(State::Queued), "deferred": count(State::Deferred), "failed": count(State::Failed)},
        "daemon": state,
        "delivery_set": set,
        "bounce_to": env.settings.bounce_to,
        "direct": {"ready": direct_ready(&checks), "checks": checks},
        "dkim_key": key_v,
    });
    let mut t = vec![
        format!(
            "relay      {}",
            if listening.is_ok() { format!("running — {submit} answers") } else { format!("not answering on {submit}: {}", listening.as_ref().err().cloned().unwrap_or_default()) }
        ),
        format!(
            "health     {}",
            health.as_ref().map(|h| format!("{} {} ({})", h["url"].as_str().unwrap_or(""), h["status"].as_str().unwrap_or("?"), h["code"])).unwrap_or_else(|| "off (mail.health.listen)".into())
        ),
        format!(
            "delivery   {}",
            match &d {
                Ok(d) => d.mode.word().to_string(),
                Err(e) => format!("broken: {e}"),
            }
        ),
        format!("queue      {} queued, {} deferred, {} failed", count(State::Queued), count(State::Deferred), count(State::Failed)),
        format!(
            "bounces    {}",
            if env.settings.bounce_to.is_empty() {
                "none (mail.bounce.to none)".to_string()
            } else {
                mail_core::addr::Addr::parse(&env.settings.bounce_to).map(|a| a.shown()).unwrap_or_else(|_| env.settings.bounce_to.clone())
            }
        ),
        format!(
            "dkim key   {}",
            match &key_v["store"].as_str() {
                Some("safe") => format!("in safe at {}{}", key_v["ref"].as_str().unwrap_or(""), key_v["resolves"].as_str().map(|e| format!(" — does not resolve now: {e}")).unwrap_or_default()),
                Some("file") => format!("a file {} — {}", key_v["path"].as_str().unwrap_or(""), key_v["note"].as_str().unwrap_or("")),
                _ => "none (no DKIM signer)".to_string(),
            }
        ),
        format!(
            "direct     {}",
            if direct_is_ready {
                "ready — its prerequisites hold".to_string()
            } else {
                format!("not ready — {} missing", checks.iter().filter(|c| !c.ok).map(|c| c.name).collect::<Vec<_>>().join(", "))
            }
        ),
    ];
    for c in &checks {
        t.push(format!("  {:<12} {} {}", c.name, if c.ok { "ok     " } else { "MISSING" }, c.said));
    }
    if !set {
        t.push("NOTE       no delivery is set: messages wait — `aoex mail set delivery --mode provider --provider mailersend …` (or --mode direct once its prerequisites hold)".into());
    }
    if let Some(l) = state.get("last").filter(|l| !l.is_null()) {
        t.push(format!("last       {} {} {} ({})", l["at"].as_str().unwrap_or(""), l["action"].as_str().unwrap_or(""), l["id"].as_str().unwrap_or(""), l["domains"]));
    }
    out(output, &v, &t.join("\n"));
    Ok(if relay.ready { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

fn fndn_health_get(url: &str) -> Result<(u16, String), String> {
    mail_core::health::http_get(url, Duration::from_secs(3))
}

pub fn test_delivery(env: &Env, to: &str, from: &str, via: ViaArg, wait_for: u64, probe_port_25: bool, output: Output) -> Result<ExitCode, Fail> {
    let to = Addr::parse(to).map_err(|e| fail(3, 1012, &[("to", to), ("reason", &e)]))?;
    if probe_port_25 {
        let c = mail_core::prereq::probe_port_25(&env.paths, &env.settings);
        eprintln!("{}", msg(if c.ok { 1016 } else { 1017 }, &[("said", &c.said)]));
    }
    let d = env.delivery()?;
    let from = if from.is_empty() {
        format!("noreply@{}", if d.dkim.domain.is_empty() { env.settings.helo.clone() } else { d.dkim.domain.clone() })
    } else {
        Addr::parse(from).map_err(|e| fail(3, 1012, &[("to", from), ("reason", &e)]))?.full()
    };
    let date = mail_core::smtp_server::rfc5322_date();
    let body = format!(
        "From: AO <{from}>\r\nTo: {to}\r\nSubject: AO mail relay test\r\nDate: {date}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nAuto-Submitted: auto-generated\r\n\r\nThis is a test message of AO's mail relay on {helo}.\r\nDelivery: {mode}.\r\nNothing needs to be done.\r\n",
        to = to.full(),
        helo = env.settings.helo,
        mode = d.mode.word(),
    );
    let (id, outcome, reason) = match via {
        ViaArg::Now => {
            let msg_bytes = mail_core::smtp_server::stamp(body.as_bytes(), "aoex-mail-test", std::net::IpAddr::from([127, 0, 0, 1]), &env.settings.helo, &from);
            let store = Store::new(&env.paths);
            let mut q = store.enqueue(&from, &[to.full()], &msg_bytes, "cli").map_err(|e| fail(3, 1004, &[("reason", &e.to_string())]))?;
            env.audit(json!({"at": mail_core::audit::now(), "by": mail_core::audit::account(), "action": "test-queued", "id": q.id, "domains": q.domains()}));
            let w = Deliverer::new(env.paths.clone(), env.settings.clone());
            let outcome = w.attempt(&mut q).word().to_string();
            (q.id.clone(), outcome, q.rcpts.first().map(|r| r.error.clone()).unwrap_or_default())
        }
        ViaArg::Relay => {
            let submit = env.settings.submit_addr();
            let addrs: Vec<std::net::SocketAddr> = submit.parse().into_iter().collect();
            let refuse = |e: String| fail(3, 1013, &[("addr", &submit), ("reason", &mail_core::addr::redact(&e))]);
            let tcp = mail_core::smtp_client::connect(&addrs, Duration::from_secs(5)).map_err(|f| refuse(f.why))?;
            let s =
                mail_core::smtp_client::Session { helo: "aoex-mail-test", host: "127.0.0.1", tls: mail_core::smtp_client::Tls::Never, login: None, timeout: Duration::from_secs(10), extra_ca: &[] };
            let (r, answer) = mail_core::smtp_client::send_reply(tcp, &s, &from, &[to.full()], body.as_bytes()).map_err(|f| refuse(f.why))?;
            if let Some(mail_core::smtp_client::RcptResult::Permanent(t) | mail_core::smtp_client::RcptResult::Temporary(t)) = r.first() {
                return Err(refuse(t.clone()));
            }
            let id = answer.rsplit(' ').next().unwrap_or("").to_string();
            if !mail_core::queue::valid_id(&id) {
                return Err(refuse(format!("no message id in its answer: {answer}")));
            }
            env.audit(json!({"at": mail_core::audit::now(), "by": mail_core::audit::account(), "action": "test-submitted", "id": id, "domains": [to.domain.clone()]}));
            let until = std::time::Instant::now() + Duration::from_secs(wait_for);
            loop {
                let seen = mail_core::audit::lines(&env.paths.audit_file())
                    .unwrap_or_default()
                    .into_iter()
                    .rev()
                    .find(|l| l["id"] == id.as_str() && matches!(l["action"].as_str(), Some("delivered" | "deferred" | "failed")));
                if let Some(l) = seen {
                    break (id, l["action"].as_str().unwrap_or("").to_string(), l["error"].as_str().unwrap_or("").to_string());
                }
                if std::time::Instant::now() >= until {
                    break (id, "waiting".to_string(), format!("no outcome from the relay within {wait_for} s (`aoex mail show queue`)"));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    };
    let v = json!({"id": id, "outcome": outcome, "via": if via == ViaArg::Relay { "relay" } else { "now" }, "mode": d.mode.word(), "domain": to.domain, "reason": reason});
    if outcome == "delivered" {
        out(output, &v, &msg(1008, &[("outcome", "delivered"), ("id", &id), ("domain", &to.domain)]));
        Ok(ExitCode::SUCCESS)
    } else {
        out(output, &v, "");
        eprintln!("{}", msg(1007, &[("outcome", &outcome), ("id", &id), ("domain", &to.domain), ("reason", &reason)]));
        Ok(ExitCode::from(1))
    }
}

fn message(env: &Env, id: &str) -> Result<Queued, Fail> {
    Store::new(&env.paths).load(id).map_err(|e| fail(3, 1004, &[("reason", &e.to_string())]))?.ok_or_else(|| fail(3, 1005, &[("id", id)]))
}

pub fn retry_message(env: &Env, id: &str) -> Result<ExitCode, Fail> {
    let mut q = message(env, id)?;
    let was = q.state.word();
    Store::new(&env.paths).retry(&mut q).map_err(|e| fail(3, 1004, &[("reason", &e.to_string())]))?;
    env.audit(json!({"at": mail_core::audit::now(), "by": mail_core::audit::account(), "action": "retry", "id": q.id, "was": was, "domains": q.domains()}));
    println!("{}", msg(1006, &[("id", id), ("what", &format!("{was} → tried again at the relay's next pass"))]));
    Ok(ExitCode::SUCCESS)
}

pub fn drop_message(env: &Env, id: &str, dry_run: bool) -> Result<ExitCode, Fail> {
    let q = message(env, id)?;
    let doms = q.domains().iter().map(|d| format!("…@{d}")).collect::<Vec<_>>().join(", ");
    if dry_run {
        println!(
            "{}",
            msg(
                8120,
                &[("command", "delete message"), ("summary", &format!("message {id} ({}, {} attempt(s), to {doms}, {} bytes) would be removed with its body", q.state.word(), q.attempts, q.size))]
            )
        );
        return Ok(ExitCode::SUCCESS);
    }
    Store::new(&env.paths).remove(id).map_err(|e| fail(3, 1004, &[("reason", &e.to_string())]))?;
    env.audit(json!({"at": mail_core::audit::now(), "by": mail_core::audit::account(), "action": "dropped", "id": id, "was": q.state.word(), "domains": q.domains()}));
    println!("{}", msg(1006, &[("id", id), ("what", "dropped")]));
    Ok(ExitCode::SUCCESS)
}

pub fn serve(env: Env) -> Result<ExitCode, Fail> {
    mail_core::serve::run(env.paths, env.settings).map_err(|e| fail(3, 1010, &[("reason", &e)]))?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn show_status_running_and_ready_only_when_the_relay_answers() {
        // a relay that does not answer: not running, not ready — with or without a health listener
        let r = Relay::of(false, None);
        assert!(!r.running && !r.ready, "show_status running/ready false when nothing answers");
        let r = Relay::of(false, Some(&json!({"code": 200})));
        assert!(!r.running && !r.ready, "show_status ready false: a health answer alone is no relay");
        // answering, but its health says no (503) or does not answer (0): running, not ready
        let r = Relay::of(true, Some(&json!({"code": 503})));
        assert!(r.running && !r.ready, "show_status ready false on a 503");
        let r = Relay::of(true, Some(&json!({"code": 0})));
        assert!(!r.ready, "show_status ready false when the health listener does not answer");
        // answering, no health listener set, or health 200: ready
        assert!(Relay::of(true, None).ready && Relay::of(true, Some(&json!({"code": 200}))).ready);
    }

    #[test]
    fn direct_ready_needs_every_prerequisite_checked_and_holding() {
        let ck = |ok| mail_core::prereq::Check { name: "ptr", ok, said: String::new() };
        assert!(!direct_ready(&[]), "nothing checked: direct delivery is not ready (false)");
        assert!(!direct_ready(&[ck(true), ck(false)]), "one prerequisite missing: false");
        assert!(direct_ready(&[ck(true), ck(true)]));
    }
}
