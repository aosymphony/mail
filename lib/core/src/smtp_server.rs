//! THE SUBMISSION LISTENER: plain SMTP on the loopback (and the node
//! address when `mail.submit.listen` names it) for the node's own senders and the
//! AO node network — Keycloak, the notifier, the families. It is no open
//! relay: a client outside `mail.submit.allow` is answered 554 at connect and
//! nothing else; there is no AUTH (who may submit is where they connect
//! from), no STARTTLS (the loopback and the node network).
//!
//! What it takes it queues before it answers 250 (the queue's files are
//! synced and renamed first), then wakes the delivery worker. A message
//! gets a `Received:` line, and a `Date:` and `Message-ID:` when it has
//! none. Limits: `mail.queue.max-size` per message (552), 100 recipients (452),
//! 1000 octets a command line, 5 minutes of silence.
//!
//! The extensions it offers: SIZE, 8BITMIME, ENHANCEDSTATUSCODES, SMTPUTF8
//! (RFC 6531: a UTF-8 address or header when MAIL FROM says SMTPUTF8), DSN
//! (RFC 3461: RET and ENVID on MAIL FROM, NOTIFY and ORCPT on RCPT TO — the
//! notices go to the envelope sender), and REQUIRETLS (RFC 8689) to a client
//! on the loopback: the loopback is no network path, so the session's own
//! lack of TLS does not weaken the message's demand for the hops after it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Duration;

use crate::addr::Addr;
use crate::config::{Settings, MAX_RECIPIENTS};
use crate::queue::Store;

/// What every session shares.
pub struct Ctx {
    pub settings: Settings,
    pub store: Store,
    pub audit: std::path::PathBuf,
    /// Wakes the delivery worker after a message is queued.
    pub wake: std::sync::Mutex<Sender<()>>,
    pub sessions: AtomicUsize,
}

/// At most this many sessions at once; the next is told 421.
pub const MAX_SESSIONS: usize = 64;

/// Serves `l` until the process ends: one thread per session.
pub fn serve(l: TcpListener, ctx: Arc<Ctx>) {
    for s in l.incoming() {
        let Ok(s) = s else { continue };
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let n = ctx.sessions.fetch_add(1, Ordering::SeqCst);
            let peer = s.peer_addr().ok();
            if n >= MAX_SESSIONS {
                let mut s = s;
                let _ = s.write_all(format!("421 4.7.0 {} too many sessions, try again later\r\n", ctx.settings.helo).as_bytes());
            } else if let Some(peer) = peer {
                session(s, peer, &ctx);
            }
            ctx.sessions.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn reply(w: &mut TcpStream, line: &str) -> std::io::Result<()> {
    w.write_all(line.as_bytes())?;
    w.write_all(b"\r\n")
}

/// The path of `MAIL FROM:<…>` / `RCPT TO:<…>` and the parameters after it.
fn path_of(arg: &str, verb: &str) -> Option<(String, String)> {
    let rest = arg.get(verb.len()..)?.trim_start();
    let rest = rest.strip_prefix('<')?;
    let end = rest.find('>')?;
    Some((rest[..end].trim().to_string(), rest[end + 1..].trim().to_string()))
}

/// One session.
pub fn session(stream: TcpStream, peer: SocketAddr, ctx: &Ctx) {
    let ip = match peer.ip() {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    let mut w = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let helo = ctx.settings.helo.clone();
    if !ctx.settings.allows(ip) {
        crate::audit::log(&serde_json::json!({"event": "refused", "client": ip.to_string(), "why": "not in mail.submit.allow"}));
        let _ = crate::audit::append(&ctx.audit, &serde_json::json!({"at": crate::audit::now(), "action": "refused-client", "client": ip.to_string()}));
        let _ = reply(&mut w, &format!("554 5.7.1 {helo} AO's relay takes mail from the node and the AO node network only"));
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let mut r = BufReader::new(stream);
    if reply(&mut w, &format!("220 {helo} ESMTP AO mail relay")).is_err() {
        return;
    }
    let max = ctx.settings.max_size;
    let mut greeted: Option<String> = None;
    let mut from: Option<String> = None;
    let mut rcpts: Vec<crate::queue::Rcpt> = Vec::new();
    let mut envelope = crate::queue::Envelope::default();
    let loopback = ip.is_loopback();
    loop {
        let mut line = Vec::new();
        match r.by_ref().take(1002).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if !line.ends_with(b"\n") {
            let _ = reply(&mut w, "500 5.5.2 a command line is at most 1000 octets");
            return;
        }
        let text = String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n']).to_string();
        let upper = text.to_ascii_uppercase();
        let verb = upper.split_whitespace().next().unwrap_or("").to_string();
        let res = match verb.as_str() {
            "EHLO" | "HELO" => {
                let name = text.split_whitespace().nth(1).unwrap_or("").to_string();
                if name.is_empty() {
                    reply(&mut w, "501 5.5.4 EHLO needs the client's name")
                } else {
                    greeted = Some(name);
                    from = None;
                    rcpts.clear();
                    if verb == "EHLO" {
                        let rt = if loopback { "\r\n250-REQUIRETLS" } else { "" };
                        reply(&mut w, &format!("250-{helo}\r\n250-SIZE {max}\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250-DSN{rt}\r\n250 ENHANCEDSTATUSCODES"))
                    } else {
                        reply(&mut w, &format!("250 {helo}"))
                    }
                }
            }
            "MAIL" if greeted.is_none() => reply(&mut w, "503 5.5.1 EHLO first"),
            "MAIL" if from.is_some() => reply(&mut w, "503 5.5.1 a transaction is open (RSET)"),
            "MAIL" => match path_of(&text, "MAIL FROM:") {
                None => reply(&mut w, "501 5.5.4 MAIL FROM:<address>"),
                Some((p, params)) => match mail_params(&params, loopback) {
                    Err(e) => reply(&mut w, &e),
                    Ok((size, env)) => {
                        let sender = if p.is_empty() { Ok(None) } else { Addr::parse(&p).map(Some) };
                        if size.is_some_and(|s| s > max) {
                            reply(&mut w, &format!("552 5.3.4 the message is larger than {max} octets"))
                        } else if sender.is_err() {
                            reply(&mut w, "553 5.1.7 the sender is no address")
                        } else if sender.as_ref().ok().and_then(|a| a.as_ref()).is_some_and(|a| a.needs_utf8()) && !env.smtputf8 {
                            reply(&mut w, "553 5.6.7 a UTF-8 address needs MAIL FROM … SMTPUTF8")
                        } else {
                            from = Some(sender.ok().flatten().map(|a| a.full()).unwrap_or_default());
                            envelope = env;
                            reply(&mut w, "250 2.1.0 OK")
                        }
                    }
                },
            },
            "RCPT" if from.is_none() => reply(&mut w, "503 5.5.1 MAIL first"),
            "RCPT" => match path_of(&text, "RCPT TO:") {
                None => reply(&mut w, "501 5.5.4 RCPT TO:<address>"),
                Some((p, params)) => match (Addr::parse(&p), rcpt_params(&params)) {
                    (Err(_), _) => reply(&mut w, "553 5.1.3 the recipient is no address"),
                    (Ok(a), _) if a.needs_utf8() && !envelope.smtputf8 => reply(&mut w, "553 5.6.7 a UTF-8 address needs MAIL FROM … SMTPUTF8"),
                    (_, Err(e)) => reply(&mut w, &e),
                    (Ok(_), _) if rcpts.len() >= MAX_RECIPIENTS => reply(&mut w, &format!("452 4.5.3 at most {MAX_RECIPIENTS} recipients a message")),
                    (Ok(a), Ok((notify, orcpt))) => {
                        let mut r = crate::queue::Rcpt::new(&a.full());
                        r.notify = notify;
                        r.orcpt = orcpt;
                        rcpts.push(r);
                        reply(&mut w, "250 2.1.5 OK")
                    }
                },
            },
            "DATA" if rcpts.is_empty() => reply(&mut w, "503 5.5.1 RCPT first"),
            "DATA" => {
                if reply(&mut w, "354 end the message with <CRLF>.<CRLF>").is_err() {
                    return;
                }
                let mut data = Vec::new();
                let mut too_big = false;
                loop {
                    let mut l = Vec::new();
                    match r.read_until(b'\n', &mut l) {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                    if l == b".\r\n" || l == b".\n" {
                        break;
                    }
                    let l = if l.starts_with(b"..") { &l[1..] } else { &l[..] };
                    if data.len() as u64 + l.len() as u64 > max {
                        too_big = true;
                    } else {
                        data.extend_from_slice(l);
                    }
                }
                let sender = from.take().unwrap_or_default();
                let to = std::mem::take(&mut rcpts);
                if too_big {
                    reply(&mut w, &format!("552 5.3.4 the message is larger than {max} octets"))
                } else {
                    let msg = stamp(&data, greeted.as_deref().unwrap_or("unknown"), ip, &helo, &sender);
                    let mut env = std::mem::take(&mut envelope);
                    env.tls_optional = tls_required_no(&msg);
                    let n_to = to.len();
                    match ctx.store.enqueue_with(&sender, to, &msg, &ip.to_string(), env) {
                        Ok(q) => {
                            crate::audit::log(
                                &serde_json::json!({"event": "queued", "id": q.id, "client": ip.to_string(), "from_domain": q.from_domain(), "domains": q.domains(), "recipients": n_to, "size": q.size}),
                            );
                            crate::metrics::GLOBAL.queued();
                            let _ = crate::audit::append(
                                &ctx.audit,
                                &serde_json::json!({"at": crate::audit::now(), "action": "queued", "id": q.id, "client": ip.to_string(), "from_domain": q.from_domain(), "domains": q.domains(), "recipients": n_to, "size": q.size}),
                            );
                            if let Ok(s) = ctx.wake.lock() {
                                let _ = s.send(());
                            }
                            reply(&mut w, &format!("250 2.0.0 OK queued as {}", q.id))
                        }
                        Err(e) => reply(&mut w, &format!("451 4.3.0 the queue could not take it: {e}")),
                    }
                }
            }
            "RSET" => {
                from = None;
                rcpts.clear();
                envelope = crate::queue::Envelope::default();
                reply(&mut w, "250 2.0.0 OK")
            }
            "NOOP" => reply(&mut w, "250 2.0.0 OK"),
            "VRFY" => reply(&mut w, "252 2.5.0 not verified"),
            "QUIT" => {
                let _ = reply(&mut w, &format!("221 2.0.0 {helo} bye"));
                return;
            }
            "STARTTLS" | "AUTH" => reply(&mut w, "502 5.5.1 not offered: the relay is reached on the node and the AO node network only"),
            _ => reply(&mut w, "500 5.5.2 unknown command"),
        };
        if res.is_err() {
            return;
        }
    }
}

/// MAIL FROM's parameters: SIZE, BODY, SMTPUTF8, RET, ENVID, REQUIRETLS
/// (REQUIRETLS from the loopback only); another is 555.
pub fn mail_params(params: &str, loopback: bool) -> Result<(Option<u64>, crate::queue::Envelope), String> {
    let mut env = crate::queue::Envelope::default();
    let mut size = None;
    for kv in params.split_whitespace() {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k.to_ascii_uppercase().as_str() {
            "SIZE" => size = Some(v.parse::<u64>().map_err(|_| "501 5.5.4 SIZE=<octets>".to_string())?),
            "BODY" if ["7BIT", "8BITMIME"].contains(&v.to_ascii_uppercase().as_str()) => {}
            "SMTPUTF8" if v.is_empty() => env.smtputf8 = true,
            "RET" => {
                env.ret = match v.to_ascii_uppercase().as_str() {
                    "FULL" => "full".into(),
                    "HDRS" => "hdrs".into(),
                    _ => return Err("501 5.5.4 RET=FULL or RET=HDRS".into()),
                }
            }
            "ENVID" if !v.is_empty() && v.len() <= 100 && v.bytes().all(|b| (33..=126).contains(&b)) => env.envid = v.to_string(),
            "REQUIRETLS" if v.is_empty() && loopback => env.require_tls = true,
            _ => return Err(format!("555 5.5.4 MAIL FROM parameter {k} not recognised")),
        }
    }
    Ok((size, env))
}

/// RCPT TO's parameters: NOTIFY (NEVER, or SUCCESS, FAILURE, DELAY) and
/// ORCPT; another is 555.
pub fn rcpt_params(params: &str) -> Result<(String, String), String> {
    let (mut notify, mut orcpt) = (String::new(), String::new());
    for kv in params.split_whitespace() {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k.to_ascii_uppercase().as_str() {
            "NOTIFY" => {
                let words: Vec<String> = v.split(',').map(|w| w.trim().to_ascii_lowercase()).collect();
                let ok = (words.len() == 1 && words[0] == "never") || words.iter().all(|w| ["success", "failure", "delay"].contains(&w.as_str()));
                if !ok || words.is_empty() {
                    return Err("501 5.5.4 NOTIFY=NEVER or SUCCESS,FAILURE,DELAY".into());
                }
                notify = words.join(",");
            }
            "ORCPT" if v.contains(';') && v.len() <= 500 => orcpt = v.to_string(),
            _ => return Err(format!("555 5.5.4 RCPT TO parameter {k} not recognised")),
        }
    }
    Ok((notify, orcpt))
}

/// Does the message carry `TLS-Required: No` (RFC 8689 §5)?
pub fn tls_required_no(msg: &[u8]) -> bool {
    let (h, _) = crate::dkim::split(msg);
    h.iter().any(|(n, v)| n.trim().eq_ignore_ascii_case("tls-required") && v.trim().eq_ignore_ascii_case("no"))
}

/// The message as queued: a `Received:` line in front; `Date:` and
/// `Message-ID:` added when it has none; CRLF line ends.
pub fn stamp(data: &[u8], client_name: &str, ip: IpAddr, helo: &str, sender: &str) -> Vec<u8> {
    let data = crate::dkim::crlf(data);
    let (headers, _) = crate::dkim::split(&data);
    let has = |n: &str| headers.iter().any(|(h, _)| h.trim().eq_ignore_ascii_case(n));
    let date = rfc5322_date();
    let safe_name: String = client_name.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '[' | ']' | ':')).take(80).collect();
    let mut out = format!("Received: from {safe_name} ([{ip}])\r\n\tby {helo} (AO mail relay) with ESMTP;\r\n\t{date}\r\n").into_bytes();
    if !has("date") {
        out.extend_from_slice(format!("Date: {date}\r\n").as_bytes());
    }
    if !has("message-id") {
        let dom = Addr::parse(sender).map(|a| a.domain).unwrap_or_else(|_| helo.to_string());
        out.extend_from_slice(format!("Message-ID: <{}@{dom}>\r\n", crate::queue::new_id()).as_bytes());
    }
    out.extend_from_slice(&data);
    out
}

/// The time now as a mail's Date header writes it (UTC).
pub fn rfc5322_date() -> String {
    let f = time::macros::format_description!("[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] +0000");
    time::OffsetDateTime::now_utc().format(&f).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(allow: &str) -> (tempfile::TempDir, Arc<Ctx>, std::sync::mpsc::Receiver<()>) {
        let d = tempfile::tempdir().unwrap();
        let paths = crate::config::Paths { home: d.path().join("h"), data: d.path().join("d") };
        let a = allow.to_string();
        let settings = Settings::load(&paths, &move |k| match k {
            "AO_MAIL_SUBMIT_ALLOW" => Some(a.clone()),
            "AO_MAIL_QUEUE_MAX_SIZE" => Some("2000".into()),
            "AO_MAIL_SMTP_HELO" => Some("relay.test".into()),
            _ => None,
        })
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let c = Arc::new(Ctx { settings, store: Store::new(&paths), audit: paths.audit_file(), wake: std::sync::Mutex::new(tx), sessions: AtomicUsize::new(0) });
        (d, c, rx)
    }

    fn talk(addr: SocketAddr, lines: &[&str]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for l in lines {
            s.write_all(l.as_bytes()).unwrap();
            s.write_all(b"\r\n").unwrap();
        }
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    fn start(c: Arc<Ctx>) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        std::thread::spawn(move || serve(l, c));
        a
    }

    #[test]
    fn a_message_is_queued_before_the_250_and_the_worker_woken() {
        let (_d, c, rx) = ctx("127.0.0.0/8");
        let a = start(c.clone());
        let out = talk(
            a,
            &[
                "EHLO kc.test",
                "MAIL FROM:<noreply@example.org> SIZE=100",
                "RCPT TO:<Ops@Example.NET>",
                "RCPT TO:<bad>",
                "DATA",
                "From: noreply@example.org",
                "Subject: hi",
                "",
                "..dot line",
                ".",
                "QUIT",
            ],
        );
        assert!(out.contains("250-SIZE 2000") && out.contains("553 5.1.3") && out.contains("250 2.0.0 OK queued as "), "{out}");
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let q = c.store.list().unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].rcpts[0].addr, "Ops@example.net");
        let body = String::from_utf8(c.store.body(&q[0]).unwrap()).unwrap();
        assert!(body.starts_with("Received: from kc.test ([127.0.0.1])") && body.contains("\r\n.dot line\r\n") && body.contains("Message-ID: <") && body.contains("Date: "), "{body}");
        let audit = std::fs::read_to_string(&c.audit).unwrap();
        assert!(audit.contains("\"queued\"") && !audit.contains("Ops@") && !audit.contains("noreply@"), "{audit}");
    }

    #[test]
    fn dsn_smtputf8_and_requiretls_are_taken_with_the_message() {
        let (_d, c, rx) = ctx("127.0.0.0/8");
        let a = start(c.clone());
        let out = talk(
            a,
            &[
                "EHLO kc.test",
                "MAIL FROM:<José@bücher.example> RET=HDRS ENVID=QQ314159",
                "MAIL FROM:<José@bücher.example> SMTPUTF8 RET=HDRS ENVID=QQ314159 REQUIRETLS",
                "RCPT TO:<ops@example.net> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;ops@example.net",
                "RCPT TO:<two@example.net> NOTIFY=SOMETIMES",
                "RCPT TO:<three@example.net> XFOO=1",
                "DATA",
                "From: José <José@bücher.example>",
                "TLS-Required: No",
                "",
                "hi",
                ".",
                "QUIT",
            ],
        );
        assert!(out.contains("250-SMTPUTF8") && out.contains("250-DSN") && out.contains("250-REQUIRETLS"), "{out}");
        assert!(out.contains("553 5.6.7") && out.contains("501 5.5.4 NOTIFY") && out.contains("555 5.5.4"), "{out}");
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let q = &c.store.list().unwrap()[0];
        assert_eq!(q.from, "José@xn--bcher-kva.example");
        assert_eq!((q.envelope.ret.as_str(), q.envelope.envid.as_str(), q.envelope.smtputf8, q.envelope.require_tls, q.envelope.tls_optional), ("hdrs", "QQ314159", true, true, true));
        assert_eq!(q.rcpts.len(), 1);
        assert_eq!((q.rcpts[0].notify.as_str(), q.rcpts[0].orcpt.as_str()), ("success,failure", "rfc822;ops@example.net"));
        assert!(q.rcpts[0].wants("success") && !crate::queue::Rcpt::new("x@example.org").wants("success"));
        // REQUIRETLS is the loopback's only
        assert!(mail_params("REQUIRETLS", false).is_err() && mail_params("REQUIRETLS", true).unwrap().1.require_tls);
    }

    #[test]
    fn a_stranger_is_refused_at_connect_and_nothing_is_queued() {
        let (_d, c, _rx) = ctx("192.0.2.0/24");
        let a = start(c.clone());
        let out = talk(a, &["EHLO x", "MAIL FROM:<a@example.org>"]);
        assert!(out.starts_with("554 5.7.1") && !out.contains("250"), "{out}");
        assert!(c.store.list().unwrap().is_empty());
    }

    #[test]
    fn order_size_and_unknown_commands() {
        let (_d, c, _rx) = ctx("127.0.0.0/8");
        let a = start(c.clone());
        let big = "x".repeat(900);
        let out = talk(
            a,
            &[
                "MAIL FROM:<a@example.org>",
                "EHLO t",
                "RCPT TO:<b@example.org>",
                "MAIL FROM:<a@example.org> SIZE=99999",
                "MAIL FROM:<>",
                "RCPT TO:<b@example.org>",
                "DATA",
                &big,
                &big,
                &big,
                ".",
                "AUTH PLAIN x",
                "FOO",
                "QUIT",
            ],
        );
        assert!(out.contains("503 5.5.1 EHLO first") && out.contains("503 5.5.1 MAIL first") && out.contains("552 5.3.4") && out.contains("502 5.5.1") && out.contains("500 5.5.2"), "{out}");
        assert!(c.store.list().unwrap().is_empty(), "a message over the limit is not queued");
    }
}
