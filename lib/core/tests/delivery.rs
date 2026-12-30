//! DELIVERY END TO END, IN PROCESS: the relay's worker against stand-ins —
//! a resolver (the MX lookup), exchangers and a provider's smarthost (the
//! sink: STARTTLS with a throw-away CA, AUTH) — nothing leaves the loopback.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use mail_core::config::{Delivery, Direct, Dkim, Mode, Paths, Settings, Smarthost, TlsRule};
use mail_core::deliver::{Deliverer, Outcome};
use mail_core::dns::{standin, Rdata, T_A, T_AAAA, T_MX};
use mail_core::queue::{RcptState, State, Store};
use mail_core::sink::{Rules, Sink};

const MSG: &[u8] = b"From: AO <noreply@example.org>\r\nTo: ops@example.net\r\nSubject: Your AO access\r\n\r\nHello, the link: https://ao.example.org/x?token=SECRET\r\n";

struct Estate {
    _dir: tempfile::TempDir,
    paths: Paths,
    env: HashMap<String, String>,
}

impl Estate {
    fn new(dns: std::net::SocketAddr, mx_port: u16) -> Estate {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths { home: dir.path().join("appl"), data: dir.path().join("data") };
        let mut env = HashMap::new();
        env.insert("AO_MAIL_DNS_RESOLVER".into(), dns.to_string());
        env.insert("AO_MAIL_DIRECT_MX_PORT".into(), mx_port.to_string());
        env.insert("AO_MAIL_SMTP_HELO".into(), "relay.example.org".into());
        env.insert("AO_MAIL_SMTP_TIMEOUT".into(), "5".into());
        env.insert("AO_MAIL_BOUNCE_TO".into(), "none".into());
        let e = Estate { _dir: dir, paths, env };
        // direct delivery unless a test sets another (the default is the provider, unset: nothing leaves)
        e.delivery(&Delivery { mode: Mode::Direct, ..Default::default() });
        e
    }
    fn settings(&self) -> Settings {
        let e = self.env.clone();
        Settings::load(&self.paths, &move |k| e.get(k).cloned()).unwrap()
    }
    fn deliverer(&self) -> Deliverer {
        Deliverer::new(self.paths.clone(), self.settings())
    }
    fn delivery(&self, d: &Delivery) {
        d.save(&self.settings().config_file).unwrap();
    }
    fn queue(&self, rcpts: &[&str]) -> mail_core::queue::Queued {
        let rc: Vec<String> = rcpts.iter().map(|s| s.to_string()).collect();
        Store::new(&self.paths).enqueue("noreply@example.org", &rc, MSG, "127.0.0.1").unwrap()
    }
    fn audit(&self) -> String {
        std::fs::read_to_string(self.paths.audit_file()).unwrap_or_default()
    }
}

/// example.net → mx.example.net (127.0.0.1); nomail.example.net a null MX.
fn dns() -> std::net::SocketAddr {
    standin(|name, t| match (name, t) {
        ("example.net" | "example.com", T_MX) => Some(vec![Rdata::Mx(10, "mx.example.net".into())]),
        ("mx.example.net", T_A) => Some(vec![Rdata::Ip("127.0.0.1".parse().unwrap())]),
        ("mx.example.net", T_AAAA) => Some(vec![]),
        ("nomail.example.net", T_MX) => Some(vec![Rdata::Mx(0, ".".into())]),
        ("smtp.provider.test", T_A) => Some(vec![Rdata::Ip("127.0.0.1".parse().unwrap())]),
        ("smtp.provider.test", T_AAAA) => Some(vec![]),
        _ => None,
    })
}

#[test]
fn direct_delivery_signs_with_dkim_and_the_audit_holds_domains_only() {
    let mx = Sink::start(Rules::default());
    let e = Estate::new(dns(), mx.addr.port());
    let key = mail_core::dkim::generate(2048).unwrap();
    let kp = mail_core::deliver::key_path(&e.paths, "example.org", "ao1");
    mail_core::queue::write_atomic(&kp, mail_core::dkim::pem(&key).as_bytes(), 0o600).unwrap();
    e.delivery(&Delivery { dkim: Dkim { domain: "example.org".into(), selector: "ao1".into(), key_ref: String::new(), ..Default::default() }, mode: Mode::Direct, ..Default::default() });
    let mut q = e.queue(&["ops@example.net", "two@example.com"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    let got = mx.messages();
    assert_eq!(got.len(), 2, "one session per recipient domain");
    let m = &got[0];
    assert!(!m.tls, "the sink offers no STARTTLS: opportunistic delivers plain");
    let text = String::from_utf8_lossy(&m.data);
    assert!(text.starts_with("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=ao1;"), "{text}");
    let pubkey = mail_core::dkim::spki(&mail_core::dkim::load(&key).unwrap()).unwrap();
    mail_core::dkim::verify(&m.data, &pubkey).unwrap();
    assert!(Store::new(&e.paths).list().unwrap().is_empty(), "a delivered message leaves the queue");
    let audit = e.audit();
    assert!(audit.contains("\"delivered\"") && audit.contains("example.net") && audit.contains("example.com"), "{audit}");
    assert!(!audit.contains("ops@") && !audit.contains("two@") && !audit.contains("noreply@") && !audit.contains("SECRET") && !audit.contains("https"), "{audit}");
    assert!(mail_core::audit::verify(&e.paths.audit_file()).unwrap().is_ok());
}

#[test]
fn a_temporary_refusal_defers_by_the_backoff_and_a_retry_delivers() {
    let once = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let o = once.clone();
    let mx = Sink::start(Rules {
        rcpt: Some(Arc::new(move |_| o.swap(false, std::sync::atomic::Ordering::SeqCst).then(|| "451 4.7.1 <ops@example.net> greylisted, see https://grey.example/".to_string()))),
        ..Default::default()
    });
    let e = Estate::new(dns(), mx.addr.port());
    let mut q = e.queue(&["ops@example.net"]);
    let w = e.deliverer();
    let Outcome::Deferred(at) = w.attempt(&mut q) else { panic!("deferred") };
    assert!(at >= mail_core::queue::now() + 55 && at <= mail_core::queue::now() + 61, "{at}");
    let back = Store::new(&e.paths).load(&q.id).unwrap().unwrap();
    assert_eq!(back.state, State::Deferred);
    assert!(back.last_error.contains("greylisted") && !back.last_error.contains("ops@") && !back.last_error.contains("https"), "{}", back.last_error);
    assert_eq!(w.run_once(), 0, "not due yet");
    let mut back = back;
    Store::new(&e.paths).retry(&mut back).unwrap();
    assert_eq!(w.run_once(), 1);
    assert_eq!(mx.messages().len(), 1);
    assert!(Store::new(&e.paths).list().unwrap().is_empty());
}

#[test]
fn a_permanent_refusal_and_a_null_mx_fail_and_a_bounce_notice_is_queued() {
    let mx = Sink::start(Rules { rcpt: Some(Arc::new(|a: &str| a.starts_with("gone").then(|| format!("550 5.1.1 <{a}> no such user")))), ..Default::default() });
    let mut e = Estate::new(dns(), mx.addr.port());
    e.env.insert("AO_MAIL_BOUNCE_TO".into(), "postmaster@example.net".into());
    let mut q = e.queue(&["gone@example.net", "x@nomail.example.net"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Failed);
    let store = Store::new(&e.paths);
    let all = store.list().unwrap();
    let failed = all.iter().find(|m| m.id == q.id).unwrap();
    assert_eq!(failed.state, State::Failed);
    assert!(failed.rcpts.iter().all(|r| r.state == RcptState::Failed));
    assert!(failed.rcpts.iter().any(|r| r.error.contains("null MX")));
    // two notices: the delivery status notification to the sender, the bounce notice to the operator
    let bounce = all.iter().find(|m| m.id != q.id && m.rcpts.iter().any(|r| r.addr.contains("postmaster@example.net"))).expect("a bounce notice");
    assert!(all.iter().any(|m| m.id != q.id && m.rcpts.iter().any(|r| r.addr.contains("noreply@example.org"))), "a DSN to the sender");
    assert_eq!(bounce.from, "", "a bounce has the null sender");
    let body = String::from_utf8(store.body(bounce).unwrap()).unwrap();
    assert!(body.contains(&q.id) && !body.contains("gone@"), "{body}");
    // the bounce itself goes out and never bounces again
    let mut b = bounce.clone();
    assert_eq!(e.deliverer().attempt(&mut b), Outcome::Delivered);
}

#[test]
fn a_message_past_the_expiry_fails() {
    let e = Estate::new(dns(), 9);
    let mut q = e.queue(&["ops@example.net"]);
    q.received -= 200_000;
    let w = e.deliverer();
    assert_eq!(w.attempt(&mut q), Outcome::Failed);
    let f = Store::new(&e.paths).load(&q.id).unwrap().unwrap();
    assert!(f.last_error.starts_with("expired after 172800 s"), "{}", f.last_error);
}

#[test]
fn the_rate_per_domain_holds_the_rest_back() {
    let mx = Sink::start(Rules::default());
    let e = Estate::new(dns(), mx.addr.port());
    e.delivery(&Delivery { direct: Direct { tls: Some(TlsRule::Opportunistic), rate_per_domain: Some(1) }, mode: Mode::Direct, ..Default::default() });
    let w = e.deliverer();
    let mut a = e.queue(&["a@example.net"]);
    let mut b = e.queue(&["b@example.net"]);
    assert_eq!(w.attempt(&mut a), Outcome::Delivered);
    assert!(matches!(w.attempt(&mut b), Outcome::Deferred(_)));
    assert!(Store::new(&e.paths).load(&b.id).unwrap().unwrap().last_error.contains("rate for example.net"));
}

/// The settings decide where the delivery file names nothing: the retry
/// waits (mail.retry.backoff), direct mode's rate (mail.direct.rate-per-domain)
/// and TLS rule (mail.direct.tls).
#[test]
fn the_settings_decide_backoff_rate_and_tls() {
    let once = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let o = once.clone();
    let mx = Sink::start(Rules { rcpt: Some(Arc::new(move |_| o.swap(false, std::sync::atomic::Ordering::SeqCst).then(|| "451 4.7.1 try later".to_string()))), ..Default::default() });
    let mut e = Estate::new(dns(), mx.addr.port());
    e.env.insert("AO_MAIL_RETRY_BACKOFF".into(), "7,11".into());
    e.env.insert("AO_MAIL_DIRECT_RATE_PER_DOMAIN".into(), "1".into());
    let w = e.deliverer();
    let mut q = e.queue(&["a@example.net"]);
    let Outcome::Deferred(at) = w.attempt(&mut q) else { panic!("deferred") };
    let now = mail_core::queue::now();
    assert!(at >= now + 6 && at <= now + 8, "the first wait is mail.retry.backoff's: {at} vs {now}");
    let mut b = e.queue(&["b@example.net"]);
    assert!(matches!(w.attempt(&mut b), Outcome::Deferred(_)));
    assert!(Store::new(&e.paths).load(&b.id).unwrap().unwrap().last_error.contains("rate for example.net (1 a minute)"));
    // mail.direct.tls required: the sink offers no STARTTLS → deferred
    let mx2 = Sink::start(Rules::default());
    let mut e2 = Estate::new(dns(), mx2.addr.port());
    e2.env.insert("AO_MAIL_DIRECT_TLS".into(), "required".into());
    let mut c = e2.queue(&["c@example.net"]);
    assert!(matches!(e2.deliverer().attempt(&mut c), Outcome::Deferred(_)));
    assert!(mx2.messages().is_empty());
}

#[test]
fn required_tls_refuses_an_exchanger_without_starttls() {
    let mx = Sink::start(Rules::default());
    let e = Estate::new(dns(), mx.addr.port());
    e.delivery(&Delivery { direct: Direct { tls: Some(TlsRule::Required), rate_per_domain: None }, mode: Mode::Direct, ..Default::default() });
    let mut q = e.queue(&["ops@example.net"]);
    assert!(matches!(e.deliverer().attempt(&mut q), Outcome::Deferred(_)));
    assert!(mx.messages().is_empty());
    assert!(Store::new(&e.paths).load(&q.id).unwrap().unwrap().last_error.contains("offers no STARTTLS"));
}

fn safe_standin(dir: &std::path::Path, password: &str) -> std::path::PathBuf {
    let p = dir.join("aoex-safe");
    std::fs::write(&p, format!("#!/bin/sh\n[ \"$1 $2 $3\" = \"resolve ref --reference\" ] || exit 2\n[ \"$4\" = \"safe://bao/kv/ao/mail/test#password\" ] || {{ echo 'aoex safe: not there' >&2; exit 1; }}\nprintf '%s\\n' '{password}'\n")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

#[test]
fn provider_mode_starttls_verified_login_from_safe_never_logged() {
    let pki = fndn_tls::testkit::TestPki::new(fndn_tls::testkit::CertKind::EcdsaP256).unwrap();
    let smarthost = Sink::start(Rules { tls: Some(mail_core::sink::server_config(&pki.cert_pem, &pki.key_pem)), login: Some(("ao-relay".into(), "pa55-w0rd".into())), ..Default::default() });
    let mut e = Estate::new(dns(), 9);
    e.env.insert("AO_MAIL_TLS_CA_FILE".into(), pki.ca_pem.display().to_string());
    let safe = safe_standin(e.paths.home.parent().unwrap(), "pa55-w0rd");
    std::env::set_var("AO_SAFE_BIN", &safe);
    e.delivery(&Delivery {
        mode: Mode::Provider,
        provider: Some(Smarthost {
            name: "smtp".into(),
            host: "localhost".into(),
            port: smarthost.addr.port(),
            starttls: true,
            ssl: false,
            smtp_user: "ao-relay".into(),
            password_ref: "safe://bao/kv/ao/mail/test#password".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut q = e.queue(&["ops@example.net", "x@example.com"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    let got = smarthost.messages();
    assert_eq!(got.len(), 1, "one session for every recipient");
    assert!(got[0].tls && got[0].login.as_deref() == Some("ao-relay"));
    assert_eq!(got[0].rcpts.len(), 2);
    let mut files = String::new();
    for entry in walk(&e.paths.data) {
        files.push_str(&String::from_utf8_lossy(&std::fs::read(entry).unwrap()));
    }
    files.push_str(&std::fs::read_to_string(&e.settings().config_file).unwrap());
    assert!(!files.contains("pa55-w0rd"), "the password is nowhere on disk");
    // a reference safe does not have: deferred, the reason names the reference, not a value
    e.delivery(&Delivery {
        mode: Mode::Provider,
        provider: Some(Smarthost {
            name: "smtp".into(),
            host: "localhost".into(),
            port: smarthost.addr.port(),
            starttls: true,
            ssl: false,
            smtp_user: "ao-relay".into(),
            password_ref: "safe://bao/kv/ao/mail/other#password".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut q = e.queue(&["ops@example.net"]);
    assert!(matches!(e.deliverer().attempt(&mut q), Outcome::Deferred(_)));
    assert!(Store::new(&e.paths).load(&q.id).unwrap().unwrap().last_error.contains("not there"));
    // the CA not trusted: the certificate is refused, nothing sent
    e.env.remove("AO_MAIL_TLS_CA_FILE");
    e.delivery(&Delivery {
        mode: Mode::Provider,
        provider: Some(Smarthost {
            name: "smtp".into(),
            host: "localhost".into(),
            port: smarthost.addr.port(),
            starttls: true,
            ssl: false,
            smtp_user: "ao-relay".into(),
            password_ref: "safe://bao/kv/ao/mail/test#password".into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    let mut q = e.queue(&["ops@example.net"]);
    assert!(matches!(e.deliverer().attempt(&mut q), Outcome::Deferred(_)));
    assert_eq!(smarthost.messages().len(), 1);
}

#[test]
fn a_login_is_never_sent_in_plain_text() {
    let smarthost = Sink::start(Rules { login: Some(("u".into(), "p".into())), ..Default::default() });
    let e = Estate::new(dns(), 9);
    e.delivery(&Delivery {
        mode: Mode::Provider,
        provider: Some(Smarthost { name: "smtp".into(), host: "127.0.0.1".into(), port: smarthost.addr.port(), starttls: false, ssl: false, smtp_user: "u".into(), password_ref: String::new(), ..Default::default() }),
        ..Default::default()
    });
    let mut q = e.queue(&["ops@example.net"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Failed);
    assert!(Store::new(&e.paths).load(&q.id).unwrap().unwrap().last_error.contains("never sent without TLS"));
}

fn walk(d: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(d) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

#[test]
fn the_daemon_takes_a_submission_and_delivers_it() {
    let mx = Sink::start(Rules::default());
    let mut e = Estate::new(dns(), mx.addr.port());
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    e.env.insert("AO_MAIL_SUBMIT_LISTEN".into(), format!("127.0.0.1:{port}"));
    e.env.insert("AO_MAIL_HEALTH_LISTEN".into(), "off".into());
    let (p, s) = (e.paths.clone(), e.settings());
    std::thread::spawn(move || mail_core::serve::run(p, s));
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let t = std::time::Instant::now();
    while std::net::TcpStream::connect(addr).is_err() && t.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let tcp = mail_core::smtp_client::connect(&[addr], Duration::from_secs(5)).unwrap();
    let s = mail_core::smtp_client::Session { helo: "kc.test", host: "127.0.0.1", tls: mail_core::smtp_client::Tls::Never, login: None, timeout: Duration::from_secs(5), extra_ca: &[] };
    let r = mail_core::smtp_client::send(tcp, &s, "noreply@example.org", &["ops@example.net".into()], MSG).unwrap();
    assert_eq!(r, vec![mail_core::smtp_client::RcptResult::Accepted]);
    let got = mx.wait(1, 10);
    assert_eq!(got.len(), 1, "woken, the worker delivers at once");
    assert!(String::from_utf8_lossy(&got[0].data).contains("Received: from kc.test ([127.0.0.1])"));
}

/// Two exchangers: mx1 first, then mx2; both here, on one port each address of the loopback answers.
fn two_exchangers() -> std::net::SocketAddr {
    standin(|name, t| match (name, t) {
        ("example.net", T_MX) => Some(vec![Rdata::Mx(10, "mx1.example.net".into()), Rdata::Mx(20, "mx2.example.net".into())]),
        ("mx1.example.net", T_A) => Some(vec![Rdata::Ip("127.0.0.1".parse().unwrap())]),
        ("mx2.example.net", T_A) => Some(vec![Rdata::Ip("127.0.0.2".parse().unwrap())]),
        ("mx1.example.net" | "mx2.example.net", T_AAAA) => Some(vec![]),
        _ => None,
    })
}

/// The two exchangers' stand-ins, on 127.0.0.1 and 127.0.0.2 at the same port.
fn pair(first: Rules, second: Rules) -> (Sink, Sink) {
    let a = Sink::start(first);
    let b = Sink::start_at(std::net::SocketAddr::from(([127, 0, 0, 2], a.addr.port())), second);
    (a, b)
}

fn smarthost(s: &Sink) -> Smarthost {
    Smarthost { name: "smtp".into(), host: "127.0.0.1".into(), port: s.addr.port(), starttls: false, ssl: false, ..Default::default() }
}

/// MA3: an exchanger that took the whole message and then said nothing may have it. The next exchanger does not get
/// the same mail at once.
#[test]
fn a_message_without_an_answer_does_not_go_to_the_next_exchanger() {
    let (mx1, mx2) = pair(Rules { silent_after_data: true, ..Default::default() }, Rules::default());
    let e = Estate::new(two_exchangers(), mx1.addr.port());
    let mut q = e.queue(&["ops@example.net"]);
    assert!(matches!(e.deliverer().attempt(&mut q), Outcome::Deferred(_)));
    assert_eq!((mx1.messages().len(), mx2.messages().len()), (1, 0), "the recipient has it once");
    assert!(q.last_error.contains("its answer did not come"), "{}", q.last_error);
}

#[test]
fn a_message_without_an_answer_goes_neither_to_the_next_smarthost_nor_directly() {
    let (first, second) = (Sink::start(Rules { silent_after_data: true, ..Default::default() }), Sink::start(Rules::default()));
    let e = Estate::new(dns(), second.addr.port());
    e.delivery(&Delivery { mode: Mode::Provider, provider: Some(smarthost(&first)), fallbacks: vec![smarthost(&second)], fallback_direct: true, ..Default::default() });
    let mut q = e.queue(&["ops@example.net"]);
    assert!(matches!(e.deliverer().attempt(&mut q), Outcome::Deferred(_)));
    assert_eq!((first.messages().len(), second.messages().len()), (1, 0));
}

/// MA2: an exchanger that refuses the relay in its greeting says nothing about the mail.
#[test]
fn a_greeting_with_5xx_goes_on_to_the_next_exchanger_and_alone_it_defers() {
    let no = || Rules { greet: Some("554 5.7.1 no service for you".into()), ..Default::default() };
    let (_mx1, mx2) = pair(no(), Rules::default());
    let e = Estate::new(two_exchangers(), mx2.addr.port());
    let mut q = e.queue(&["ops@example.net"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    assert_eq!(mx2.messages().len(), 1);
    let alone = Sink::start(no());
    let e = Estate::new(dns(), alone.addr.port());
    let mut q = e.queue(&["ops@example.net"]);
    assert!(matches!(e.deliverer().attempt(&mut q), Outcome::Deferred(_)), "the block may be lifted before the mail is too old");
}

/// MA1: a password that was changed at the provider bounces nothing.
#[test]
fn a_refused_login_goes_on_to_the_next_smarthost_and_alone_it_defers() {
    let pki = fndn_tls::testkit::TestPki::new(fndn_tls::testkit::CertKind::EcdsaP256).unwrap();
    let tls = || Some(mail_core::sink::server_config(&pki.cert_pem, &pki.key_pem));
    let first = Sink::start(Rules { tls: tls(), login: Some(("ao-relay".into(), "the new one".into())), ..Default::default() });
    let second = Sink::start(Rules::default());
    let mut e = Estate::new(dns(), 9);
    e.env.insert("AO_MAIL_TLS_CA_FILE".into(), pki.ca_pem.display().to_string());
    let one = Smarthost { host: "localhost".into(), starttls: true, smtp_user: "ao-relay".into(), ..smarthost(&first) };
    e.delivery(&Delivery { mode: Mode::Provider, provider: Some(one.clone()), ..Default::default() });
    let mut q = e.queue(&["ops@example.net"]);
    assert!(matches!(e.deliverer().attempt(&mut q), Outcome::Deferred(_)), "{:?}", q.last_error);
    assert!(q.last_error.contains("the login: 535"), "{}", q.last_error);
    e.delivery(&Delivery { mode: Mode::Provider, provider: Some(one), fallbacks: vec![smarthost(&second)], ..Default::default() });
    let mut q = e.queue(&["ops@example.net"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    assert_eq!((first.messages().len(), second.messages().len()), (0, 1));
}

/// MA4: the state of a message whose directory takes no writing.
#[test]
fn who_has_the_mail_is_not_forgotten_when_the_queue_takes_no_writing() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc_geteuid() } == 0 {
        return; // (root writes anywhere)
    }
    let queue = Arc::new(std::sync::Mutex::new(std::path::PathBuf::new()));
    let dir = queue.clone();
    // the disk is full from the moment the second recipient is asked for
    let mx = Sink::start(Rules {
        rcpt: Some(Arc::new(move |a: &str| {
            a.starts_with("later").then(|| {
                std::fs::set_permissions(&*dir.lock().unwrap(), std::fs::Permissions::from_mode(0o500)).unwrap();
                "451 4.2.1 later".to_string()
            })
        })),
        ..Default::default()
    });
    let e = Estate::new(dns(), mx.addr.port());
    let q = e.queue(&["now@example.net", "later@example.net"]);
    let store = Store::new(&e.paths);
    *queue.lock().unwrap() = store.queue.clone();
    let w = e.deliverer();
    // each pass reads the message from the disk, as the worker does
    let pass = || w.attempt(&mut store.load(&q.id).unwrap().unwrap());
    assert!(matches!(pass(), Outcome::Deferred(_)));
    assert_eq!(mx.messages().len(), 1);
    pass();
    pass();
    assert_eq!(mx.messages().len(), 1, "now@ has it: not again");
    std::fs::set_permissions(&store.queue, std::fs::Permissions::from_mode(0o700)).unwrap();
    pass();
    let back = store.load(&q.id).unwrap().unwrap();
    assert_eq!(back.rcpts.iter().map(|r| r.state).collect::<Vec<_>>(), [RcptState::Sent, RcptState::Pending], "written as soon as it can be");
    assert!(e.audit().contains("queue-not-written"));
}

extern "C" {
    #[link_name = "geteuid"]
    fn libc_geteuid() -> u32;
}

/// MA6: a message a person dropped while the worker had it in its list: nothing is sent, no bounce.
#[test]
fn a_dropped_message_is_neither_sent_nor_bounced() {
    let mx = Sink::start(Rules::default());
    let mut e = Estate::new(dns(), mx.addr.port());
    e.env.insert("AO_MAIL_BOUNCE_TO".into(), "postmaster@example.net".into());
    let mut q = e.queue(&["ops@example.net"]);
    let store = Store::new(&e.paths);
    store.remove(&q.id).unwrap();
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Dropped);
    assert!(store.list().unwrap().is_empty(), "no notice is queued");
    assert!(mx.messages().is_empty());
}

/// MA7: a message a rate holds back was not tried: no attempt is counted, it is due when the rate has room.
#[test]
fn waiting_for_a_rate_is_no_attempt() {
    let mx = Sink::start(Rules::default());
    let e = Estate::new(dns(), mx.addr.port());
    e.delivery(&Delivery { direct: Direct { tls: None, rate_per_domain: Some(1) }, mode: Mode::Direct, ..Default::default() });
    let w = e.deliverer();
    assert_eq!(w.attempt(&mut e.queue(&["a@example.net"])), Outcome::Delivered);
    let mut b = e.queue(&["b@example.net"]);
    for _ in 0..3 {
        let Outcome::Deferred(at) = w.attempt(&mut b) else { panic!("the rate is used up") };
        assert!(at <= mail_core::queue::now() + 61, "within the minute of the rate");
    }
    assert_eq!(b.attempts, 0);
}

/// MA5: an envelope that does not read is told, and the health is not green.
#[test]
fn an_unreadable_message_is_told_once() {
    let mx = Sink::start(Rules::default());
    let e = Estate::new(dns(), mx.addr.port());
    let q = e.queue(&["ops@example.net"]);
    let store = Store::new(&e.paths);
    std::fs::write(store.queue.join(format!("{}.json", q.id)), "").unwrap();
    let w = e.deliverer();
    w.run_once();
    w.run_once();
    assert_eq!(e.audit().matches("queue-file-unreadable").count(), 1, "{}", e.audit());
    assert!(mail_core::health::queue_numbers(&store).unwrap_err().contains("do not read"));
}

/// MA8: `test message --via now` sends its message itself; the relay that runs beside it leaves it alone.
#[test]
fn a_held_message_is_not_the_relays() {
    let mx = Sink::start(Rules::default());
    let e = Estate::new(dns(), mx.addr.port());
    let mut q = Store::new(&e.paths).enqueue_held("noreply@example.org", &["ops@example.net".into()], MSG, "cli", mail_core::queue::now() + 600).unwrap();
    assert_eq!(e.deliverer().run_once(), 0);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    assert_eq!(mx.messages().len(), 1);
}
