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
    let mut rcpts: Vec<String> = Vec::new();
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
                        reply(&mut w, &format!("250-{helo}\r\n250-SIZE {max}\r\n250-8BITMIME\r\n250 ENHANCEDSTATUSCODES"))
                    } else {
                        reply(&mut w, &format!("250 {helo}"))
                    }
                }
            }
            "MAIL" if greeted.is_none() => reply(&mut w, "503 5.5.1 EHLO first"),
            "MAIL" if from.is_some() => reply(&mut w, "503 5.5.1 a transaction is open (RSET)"),
            "MAIL" => match path_of(&text, "MAIL FROM:") {
                None => reply(&mut w, "501 5.5.4 MAIL FROM:<address>"),
                Some((p, params)) => {
                    let size = params.split_whitespace().find_map(|kv| kv.to_ascii_uppercase().strip_prefix("SIZE=").and_then(|v| v.parse::<u64>().ok()));
                    if size.is_some_and(|s| s > max) {
                        reply(&mut w, &format!("552 5.3.4 the message is larger than {max} octets"))
                    } else if !p.is_empty() && Addr::parse(&p).is_err() {
                        reply(&mut w, "553 5.1.7 the sender is no address")
                    } else {
                        from = Some(p);
                        reply(&mut w, "250 2.1.0 OK")
                    }
                }
            },
            "RCPT" if from.is_none() => reply(&mut w, "503 5.5.1 MAIL first"),
            "RCPT" => match path_of(&text, "RCPT TO:") {
                None => reply(&mut w, "501 5.5.4 RCPT TO:<address>"),
                Some((p, _)) => match Addr::parse(&p) {
                    Err(_) => reply(&mut w, "553 5.1.3 the recipient is no address"),
                    Ok(_) if rcpts.len() >= MAX_RECIPIENTS => reply(&mut w, &format!("452 4.5.3 at most {MAX_RECIPIENTS} recipients a message")),
                    Ok(a) => {
                        rcpts.push(a.full());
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
                    match ctx.store.enqueue(&sender, &to, &msg, &ip.to_string()) {
                        Ok(q) => {
                            crate::audit::log(
                                &serde_json::json!({"event": "queued", "id": q.id, "client": ip.to_string(), "from_domain": q.from_domain(), "domains": q.domains(), "recipients": to.len(), "size": q.size}),
                            );
                            let _ = crate::audit::append(
                                &ctx.audit,
                                &serde_json::json!({"at": crate::audit::now(), "action": "queued", "id": q.id, "client": ip.to_string(), "from_domain": q.from_domain(), "domains": q.domains(), "recipients": to.len(), "size": q.size}),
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
