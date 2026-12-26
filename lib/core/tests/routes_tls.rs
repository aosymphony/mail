//! ROUTES, FAILOVER, TRANSPORT SECURITY AND NOTICES, IN PROCESS: the
//! relay's worker against stand-ins — a (validating) resolver, exchangers,
//! smarthosts and an MTA-STS policy host on the loopback; nothing leaves it.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use mail_core::config::{Delivery, Dkim, Mode, Paths, Route, Settings, Smarthost};
use mail_core::deliver::{Deliverer, Outcome};
use mail_core::dns::{standin_ad, Rdata, T_A, T_AAAA, T_MX, T_TLSA, T_TXT};
use mail_core::queue::{Envelope, Rcpt, Store};
use mail_core::sink::{https_standin, server_config, Rules, Sink};

const MSG: &[u8] = b"From: AO <noreply@example.org>\r\nTo: ops@example.net\r\nSubject: Your AO access\r\n\r\nHello\r\n";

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
        for (k, v) in [
            ("AO_MAIL_DNS_RESOLVER", dns.to_string()),
            ("AO_MAIL_DIRECT_MX_PORT", mx_port.to_string()),
            ("AO_MAIL_SMTP_HELO", "relay.example.org".into()),
            ("AO_MAIL_SMTP_TIMEOUT", "5".into()),
            ("AO_MAIL_BOUNCE_TO", "none".into()),
        ] {
            env.insert(k.to_string(), v);
        }
        let e = Estate { _dir: dir, paths, env };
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
    fn queue_env(&self, from: &str, rcpts: Vec<Rcpt>, env: Envelope) -> mail_core::queue::Queued {
        Store::new(&self.paths).enqueue_with(from, rcpts, MSG, "127.0.0.1", env).unwrap()
    }
    fn queue(&self, rcpts: &[&str]) -> mail_core::queue::Queued {
        self.queue_env("noreply@example.org", rcpts.iter().map(|r| Rcpt::new(r)).collect(), Envelope::default())
    }
    fn audit(&self) -> String {
        std::fs::read_to_string(self.paths.audit_file()).unwrap_or_default()
    }
}

/// A certificate for `name` from the test CA (the MTA-STS policy host's).
fn leaf_for(pki: &fndn_tls::testkit::TestPki, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let d = &pki.dir;
    let run = |args: &[&str]| assert!(std::process::Command::new("openssl").current_dir(d).args(args).output().unwrap().status.success(), "openssl {args:?}");
    run(&["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-keyout", "sts.key", "-out", "sts.csr", "-nodes", "-subj", &format!("/CN={name}")]);
    std::fs::write(d.join("sts.ext"), format!("subjectAltName=DNS:{name}\nextendedKeyUsage=serverAuth\n")).unwrap();
    run(&["x509", "-req", "-in", "sts.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "sts.pem", "-days", "2", "-extfile", "sts.ext"]);
    (d.join("sts.pem"), d.join("sts.key"))
}

fn host(port: u16) -> Smarthost {
    Smarthost { name: "smtp".into(), host: "127.0.0.1".into(), port, starttls: false, ..Default::default() }
}

/// example.net → localhost (127.0.0.1), not validated; secure.example → localhost, validated.
fn dns(extra: impl Fn(&str, u16) -> Option<(Vec<Rdata>, bool)> + Send + 'static) -> std::net::SocketAddr {
    standin_ad(move |name, t| {
        if let Some(r) = extra(name, t) {
            return Some(r);
        }
        match (name, t) {
            ("example.net" | "example.com" | "sts.example" | "secure.example" | "utf.example", T_MX) => Some((vec![Rdata::Mx(10, "localhost".into())], name == "secure.example")),
            ("localhost", T_A) => Some((vec![Rdata::Ip("127.0.0.1".parse().unwrap())], true)),
            ("localhost", T_AAAA) => Some((vec![], true)),
            ("mta-sts.sts.example", T_A) => Some((vec![Rdata::Ip("127.0.0.1".parse().unwrap())], false)),
            ("mta-sts.sts.example", T_AAAA) => Some((vec![], false)),
            _ => None,
        }
    })
}

#[test]
fn failover_to_the_next_smarthost_then_direct_and_a_route_of_its_own() {
    let down = Sink::start(Rules { greet: Some("421 4.3.2 busy".into()), ..Default::default() });
    let second = Sink::start(Rules::default());
    let mx = Sink::start(Rules::default());
    let e = Estate::new(dns(|_, _| None), mx.addr.port());
    let mut d = Delivery { mode: Mode::Provider, provider: Some(host(down.addr.port())), fallbacks: vec![host(second.addr.port())], ..Default::default() };
    e.delivery(&d);
    let mut q = e.queue(&["ops@example.net"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    assert_eq!(second.messages().len(), 1, "the second smarthost took it");
    assert!(e.audit().contains("\"failover\""), "{}", e.audit());
    // every smarthost down: direct after them when the delivery says so
    d.fallbacks.clear();
    d.fallback_direct = true;
    e.delivery(&d);
    let mut q = e.queue(&["ops@example.net"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    assert_eq!(mx.messages().len(), 1, "the exchanger took it directly");
    assert!(e.audit().contains("\"fallback-direct\""));
    // without the fallback: it waits
    d.fallback_direct = false;
    e.delivery(&d);
    let mut q = e.queue(&["ops@example.net"]);
    assert!(matches!(e.deliverer().attempt(&mut q), Outcome::Deferred(_)));
    // a route: example.com goes direct in provider mode; example.net through its own smarthost
    let own = Sink::start(Rules::default());
    d.routes = vec![Route { domain: "example.com".into(), mode: Mode::Direct, provider: None }, Route { domain: "example.net".into(), mode: Mode::Provider, provider: Some(host(own.addr.port())) }];
    e.delivery(&d);
    let mut q = e.queue(&["a@example.com", "b@example.net"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    assert_eq!(mx.messages().len(), 2);
    assert_eq!(own.messages().len(), 1);
    assert_eq!(own.messages()[0].rcpts, vec!["b@example.net"]);
    // a smarthost's own rate: one a minute, the second waits
    d.routes.clear();
    d.provider = Some(Smarthost { rate_per_minute: 1, ..host(own.addr.port()) });
    e.delivery(&d);
    let w = e.deliverer();
    let mut q1 = e.queue(&["c@example.net"]);
    let mut q2 = e.queue(&["d@example.net"]);
    assert_eq!(w.attempt(&mut q1), Outcome::Delivered);
    assert!(matches!(w.attempt(&mut q2), Outcome::Deferred(_)));
    assert!(Store::new(&e.paths).load(&q2.id).unwrap().unwrap().last_error.contains("a minute"));
}

#[test]
fn a_throttling_domain_is_paused_and_the_metrics_count_it() {
    let mx = Sink::start(Rules { rcpt: Some(Arc::new(|_| Some("451 4.7.28 rate limited, slow down".to_string()))), ..Default::default() });
    let e = Estate::new(dns(|_, _| None), mx.addr.port());
    let w = e.deliverer();
    let mut q = e.queue(&["ops@example.net"]);
    assert!(matches!(w.attempt(&mut q), Outcome::Deferred(_)));
    assert!(w.paused_until("example.net") > mail_core::queue::now() + 250);
    let mut q2 = e.queue(&["two@example.net"]);
    assert!(matches!(w.attempt(&mut q2), Outcome::Deferred(_)));
    assert!(Store::new(&e.paths).load(&q2.id).unwrap().unwrap().last_error.contains("throttles"), "no connection while paused");
    assert!(e.audit().contains("\"throttled\""));
    let m = mail_core::metrics::GLOBAL.render(None);
    assert!(m.contains("ao_mail_throttled_total{domain=\"example.net\"}"), "{m}");
    assert!(m.contains("outcome=\"deferred\",mode=\"direct\",domain=\"example.net\""), "{m}");
}

#[test]
fn the_sender_gets_a_failure_notice_and_a_success_one_when_asked() {
    let mx = Sink::start(Rules { rcpt: Some(Arc::new(|a: &str| a.starts_with("gone").then(|| "550 5.1.1 no such user".to_string()))), ..Default::default() });
    let e = Estate::new(dns(|_, _| None), mx.addr.port());
    let mut ok = Rcpt::new("ops@example.net");
    ok.notify = "success".into();
    let gone = Rcpt::new("gone@example.net");
    let mut never = Rcpt::new("gone2@example.net");
    never.notify = "never".into();
    let mut q = e.queue_env("sender@example.org", vec![ok, gone, never], Envelope { envid: "E1".into(), ..Default::default() });
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Failed);
    let notices: Vec<_> = Store::new(&e.paths).list().unwrap().into_iter().filter(|m| m.from.is_empty()).collect();
    assert_eq!(notices.len(), 2, "a failure notice and a relayed one");
    let bodies: Vec<String> = notices.iter().map(|m| String::from_utf8(Store::new(&e.paths).body(m).unwrap()).unwrap()).collect();
    let failed = bodies.iter().find(|b| b.contains("Action: failed")).expect("a failure notice");
    assert!(failed.contains("Final-Recipient: rfc822; gone@example.net") && !failed.contains("gone2@") && failed.contains("Original-Envelope-Id: E1") && failed.contains("Status: 5.1.1"), "{failed}");
    assert!(bodies.iter().any(|b| b.contains("Action: relayed") && b.contains("ops@example.net")));
    assert!(notices.iter().all(|m| m.rcpts[0].addr == "sender@example.org"));
    // a next hop that offers DSN gets the parameters and the duty
    let dsn = Sink::start(Rules { ext: vec!["DSN".into()], ..Default::default() });
    let e = Estate::new(dns(|_, _| None), dsn.addr.port());
    let mut ok = Rcpt::new("ops@example.net");
    ok.notify = "success,failure".into();
    ok.orcpt = "rfc822;ops@example.net".into();
    let mut q = e.queue_env("sender@example.org", vec![ok], Envelope { envid: "E2".into(), ret: "hdrs".into(), ..Default::default() });
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    let got = &dsn.messages()[0];
    assert!(got.mail_params.contains("RET=HDRS") && got.mail_params.contains("ENVID=E2"), "{}", got.mail_params);
    assert_eq!(got.rcpt_params, vec!["NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;ops@example.net"]);
    assert!(Store::new(&e.paths).list().unwrap().is_empty(), "no relayed notice: the next hop took it on");
}

#[test]
fn smtputf8_is_passed_on_or_the_message_fails() {
    let with = Sink::start(Rules { ext: vec!["SMTPUTF8".into()], ..Default::default() });
    let e = Estate::new(dns(|_, _| None), with.addr.port());
    let env = Envelope { smtputf8: true, ..Default::default() };
    let mut q = e.queue_env("José@example.org", vec![Rcpt::new("ops@example.net")], env.clone());
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    assert!(with.messages()[0].mail_params.contains("SMTPUTF8"));
    let without = Sink::start(Rules::default());
    let e = Estate::new(dns(|_, _| None), without.addr.port());
    let mut q = e.queue_env("José@example.org", vec![Rcpt::new("ops@example.net")], env);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Failed);
    assert!(Store::new(&e.paths).load(&q.id).unwrap().unwrap().last_error.contains("5.6.7"));
}

#[test]
fn mta_sts_enforce_needs_a_matching_exchanger_with_a_verified_certificate() {
    let pki = fndn_tls::testkit::TestPki::new(fndn_tls::testkit::CertKind::EcdsaP256).unwrap();
    let tls = server_config(&pki.cert_pem, &pki.key_pem);
    let mx = Sink::start(Rules { tls: Some(tls), ..Default::default() });
    let (sc, sk) = leaf_for(&pki, "mta-sts.sts.example");
    let tls = server_config(&sc, &sk);
    let policy_ok = https_standin(tls.clone(), "version: STSv1\r\nmode: enforce\r\nmx: localhost\r\nmax_age: 86400\r\n".into());
    let d = dns(|n, t| match (n, t) {
        ("_mta-sts.sts.example", T_TXT) => Some((vec![Rdata::Txt("v=STSv1; id=20261223".into())], false)),
        ("_smtp._tls.sts.example", T_TXT) => Some((vec![Rdata::Txt("v=TLSRPTv1; rua=mailto:tls@sts.example".into())], false)),
        _ => None,
    });
    let mut e = Estate::new(d, mx.addr.port());
    e.env.insert("AO_MAIL_TLS_CA_FILE".into(), pki.ca_pem.display().to_string());
    e.env.insert("AO_MAIL_MTA_STS_PORT".into(), policy_ok.port().to_string());
    let mut q = e.queue(&["ops@sts.example"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    assert!(mx.messages()[0].tls, "enforce: STARTTLS, verified");
    let cached = mail_core::mtasts::cached(&e.paths, "sts.example").unwrap();
    assert_eq!((cached.mode.as_str(), cached.id.as_str()), ("enforce", "20261223"));
    let day = mail_core::tlsrpt::load(&e.paths, &mail_core::tlsrpt::day_of(mail_core::queue::now()));
    assert_eq!((day["sts.example"].policy_type.as_str(), day["sts.example"].success), ("sts", 1));
    // a policy that names another exchanger: nothing is sent, the mail waits
    let other = https_standin(tls, "version: STSv1\r\nmode: enforce\r\nmx: mx.elsewhere.example\r\nmax_age: 86400\r\n".into());
    let _ = std::fs::remove_dir_all(e.paths.mta_sts_dir());
    e.env.insert("AO_MAIL_MTA_STS_PORT".into(), other.port().to_string());
    let mut q = e.queue(&["ops@sts.example"]);
    assert!(matches!(e.deliverer().attempt(&mut q), Outcome::Deferred(_)));
    assert!(Store::new(&e.paths).load(&q.id).unwrap().unwrap().last_error.contains("MTA-STS"));
    assert_eq!(mx.messages().len(), 1);
    // the CA not trusted: the certificate fails, nothing sent, the failure counted
    let _ = std::fs::remove_dir_all(e.paths.mta_sts_dir());
    e.env.insert("AO_MAIL_MTA_STS_PORT".into(), policy_ok.port().to_string());
    let s = e.settings();
    let r = mail_core::dns::Resolver::new(&s.resolver, Duration::from_secs(2)).unwrap();
    assert!(mail_core::mtasts::policy(&e.paths, &s, &r, "sts.example", mail_core::queue::now()).is_some());
    e.env.remove("AO_MAIL_TLS_CA_FILE");
    let mut q = e.queue(&["ops@sts.example"]);
    assert!(matches!(e.deliverer().attempt(&mut q), Outcome::Deferred(_)), "the cached policy holds");
    assert_eq!(mx.messages().len(), 1);
    let day = mail_core::tlsrpt::load(&e.paths, &mail_core::tlsrpt::day_of(mail_core::queue::now()));
    assert!(day["sts.example"].failures.keys().any(|k| k.starts_with("certificate-not-trusted")), "{:?}", day["sts.example"]);
    // TLS-Required: No — the policy is not enforced for that message
    let mut q = e.queue_env("noreply@example.org", vec![Rcpt::new("ops@sts.example")], Envelope { tls_optional: true, ..Default::default() });
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
}

#[test]
fn dane_ee_is_enforced_when_the_records_are_validated() {
    let pki = fndn_tls::testkit::TestPki::new(fndn_tls::testkit::CertKind::EcdsaP256).unwrap();
    let leaf = mail_core::dane::pem_certs(&std::fs::read_to_string(&pki.cert_pem).unwrap()).remove(0);
    let spki = mail_core::dane::spki_of(&leaf).unwrap();
    let good = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &spki).as_ref().to_vec();
    let mx = Sink::start(Rules { tls: Some(server_config(&pki.cert_pem, &pki.key_pem)), ..Default::default() });
    let port = mx.addr.port();
    let (g, p) = (good.clone(), port);
    let d = dns(move |n, t| match (n, t) {
        (n, T_TLSA) if n == format!("_{p}._tcp.localhost") => Some((vec![Rdata::Tlsa(3, 1, 1, g.clone())], true)),
        _ => None,
    });
    let e = Estate::new(d, port);
    // no CA file: the certificate is trusted by its TLSA record alone
    let mut q = e.queue(&["ops@secure.example"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    assert!(mx.messages()[0].tls);
    let day = mail_core::tlsrpt::load(&e.paths, &mail_core::tlsrpt::day_of(mail_core::queue::now()));
    assert_eq!(day["secure.example"].policy_type, "tlsa");
    // a record that does not match: nothing sent
    let d = dns(move |n, t| match (n, t) {
        (n, T_TLSA) if n == format!("_{p}._tcp.localhost") => Some((vec![Rdata::Tlsa(3, 1, 1, vec![9; 32])], true)),
        _ => None,
    });
    let e = Estate::new(d, port);
    let mut q = e.queue(&["ops@secure.example"]);
    assert!(matches!(e.deliverer().attempt(&mut q), Outcome::Deferred(_)));
    assert_eq!(mx.messages().len(), 1);
    // the MX not validated (example.net): no DANE, opportunistic as before
    let mut q = e.queue(&["ops@example.net"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    // REQUIRETLS: an exchanger authenticated by DANE that does not offer REQUIRETLS — failed, the sender told
    let d = dns(move |n, t| match (n, t) {
        (n, T_TLSA) if n == format!("_{p}._tcp.localhost") => Some((vec![Rdata::Tlsa(3, 1, 1, good.clone())], true)),
        _ => None,
    });
    let e = Estate::new(d, port);
    let mut q = e.queue_env("sender@example.org", vec![Rcpt::new("ops@secure.example")], Envelope { require_tls: true, ..Default::default() });
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Failed);
    assert!(Store::new(&e.paths).load(&q.id).unwrap().unwrap().last_error.contains("5.7.30"));
    let mut q = e.queue_env("sender@example.org", vec![Rcpt::new("ops@example.net")], Envelope { require_tls: true, ..Default::default() });
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Failed, "neither DANE nor MTA-STS: REQUIRETLS cannot be met");
}

#[test]
fn requiretls_is_passed_to_a_dane_exchanger_that_offers_it() {
    let pki = fndn_tls::testkit::TestPki::new(fndn_tls::testkit::CertKind::EcdsaP256).unwrap();
    let leaf = mail_core::dane::pem_certs(&std::fs::read_to_string(&pki.cert_pem).unwrap()).remove(0);
    let good = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &mail_core::dane::spki_of(&leaf).unwrap()).as_ref().to_vec();
    let mx = Sink::start(Rules { tls: Some(server_config(&pki.cert_pem, &pki.key_pem)), ext: vec!["REQUIRETLS".into()], ..Default::default() });
    let p = mx.addr.port();
    let e = Estate::new(
        dns(move |n, t| match (n, t) {
            (n, T_TLSA) if n == format!("_{p}._tcp.localhost") => Some((vec![Rdata::Tlsa(3, 1, 1, good.clone())], true)),
            _ => None,
        }),
        p,
    );
    let mut q = e.queue_env("sender@example.org", vec![Rcpt::new("ops@secure.example")], Envelope { require_tls: true, ..Default::default() });
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    assert!(mx.messages()[0].mail_params.contains("REQUIRETLS"));
}

#[test]
fn rsa_and_ed25519_sign_and_a_rotation_switches_after_its_time() {
    let mx = Sink::start(Rules::default());
    let e = Estate::new(dns(|_, _| None), mx.addr.port());
    let rsa_old = mail_core::dkim::generate(2048).unwrap();
    let rsa_new = mail_core::dkim::generate(2048).unwrap();
    let ed = mail_core::dkim::generate_ed25519().unwrap();
    for (sel, k) in [("ao1", &rsa_old), ("ao2", &rsa_new), ("ed1", &ed)] {
        mail_core::queue::write_atomic(&mail_core::deliver::key_path(&e.paths, "example.org", sel), mail_core::dkim::pem(k).as_bytes(), 0o600).unwrap();
    }
    let now = mail_core::queue::now();
    let rot = mail_core::config::Rotation { algorithm: "rsa".into(), old_selector: "ao1".into(), old_key_ref: String::new(), old_record: "v=DKIM1; k=rsa; p=OLD".into(), new_selector: "ao2".into(), switch_at: now + 3600, retire_at: now + 7200 };
    let mut d = Delivery { mode: Mode::Direct, dkim: Dkim { domain: "example.org".into(), selector: "ao2".into(), ed25519_selector: "ed1".into(), rotations: vec![rot], ..Default::default() }, ..Default::default() };
    e.delivery(&d);
    let mut q = e.queue(&["ops@example.net"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    let m = &mx.messages()[0].data;
    let text = String::from_utf8_lossy(m);
    assert!(text.contains("s=ao1;") && !text.contains("s=ao2;") && text.contains("a=ed25519-sha256") && text.contains("s=ed1;"), "before the switch the old key signs: {text}");
    let spki = |k: &[u8]| mail_core::dkim::spki(&mail_core::dkim::load(k).unwrap()).unwrap();
    mail_core::dkim::verify_alg(m, "rsa-sha256", &spki(&rsa_old)).unwrap();
    let mail_core::dkim::Key::Ed25519(edk) = mail_core::dkim::load_any("ed25519", &ed).unwrap() else { unreachable!() };
    use aws_lc_rs::signature::KeyPair as _;
    mail_core::dkim::verify_alg(m, "ed25519-sha256", edk.public_key().as_ref()).unwrap();
    // past the switch: the new key signs
    d.dkim.rotations[0].switch_at = now - 1;
    e.delivery(&d);
    let mut q = e.queue(&["ops@example.net"]);
    assert_eq!(e.deliverer().attempt(&mut q), Outcome::Delivered);
    let m = &mx.messages()[1].data;
    assert!(String::from_utf8_lossy(m).contains("s=ao2;"));
    mail_core::dkim::verify_alg(m, "rsa-sha256", &spki(&rsa_new)).unwrap();
}
