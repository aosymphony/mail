//! THE SMTP CLIENT of the relay: one connection, one message, its
//! recipients — EHLO (HELO when refused), STARTTLS by the rule of the
//! delivery (required: the certificate verified; opportunistic: encrypted,
//! the certificate not asked to verify; never: a test sink), TLS from the
//! first byte for port 465, AUTH PLAIN or LOGIN only over TLS, MAIL FROM
//! with SIZE, RCPT TO per recipient, DATA with the dot doubled, QUIT.
//!
//! Every answer is kept as the remote's line; what goes into the audit is
//! redacted by the caller ([`crate::addr::redact`]).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

/// How the client treats TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls {
    /// No TLS at all (a test sink, the loopback).
    Never,
    /// STARTTLS when offered; the certificate is not verified.
    Opportunistic,
    /// STARTTLS (or the connection fails); the certificate verified.
    Required,
    /// TLS from the first byte (port 465); the certificate verified.
    Implicit,
}

/// An answer: its code and its text (the last line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub text: String,
}

impl Reply {
    pub fn temporary(&self) -> bool {
        (400..500).contains(&self.code)
    }
}

/// A failure of the whole attempt: temporary (try again) or permanent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub permanent: bool,
    pub why: String,
    /// The whole message was given to the server and its answer never came: it may have taken it. No other server gets
    /// it in this attempt, else the recipients could have it twice.
    pub unsure: bool,
    /// Nothing was tried: a rate or a pause holds the message until then (the relay's clock, seconds).
    pub waits: Option<u64>,
}

impl Failure {
    pub fn temp(why: impl Into<String>) -> Failure {
        Failure { permanent: false, why: why.into(), unsure: false, waits: None }
    }
    /// Not tried: held back until `at`.
    pub fn wait(why: impl Into<String>, at: u64) -> Failure {
        Failure { waits: Some(at), ..Failure::temp(why) }
    }
    pub fn perm(why: impl Into<String>) -> Failure {
        Failure { permanent: true, ..Failure::temp(why) }
    }
    fn of(r: &Reply, what: &str) -> Failure {
        Failure { permanent: r.code >= 500, ..Failure::temp(format!("{what}: {}", r.text)) }
    }
    /// The server refuses this relay, not the message (its greeting, EHLO, the login): whatever the code, another
    /// server may take the message, and so may this one once the password or the block is put right.
    fn of_host(r: &Reply, what: &str) -> Failure {
        Failure::temp(format!("{what}: {}", r.text))
    }
}

/// What happened to each recipient of a sent message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RcptResult {
    Accepted,
    Temporary(String),
    Permanent(String),
}

/// One attempt's parameters.
pub struct Session<'a> {
    pub helo: &'a str,
    /// The name the certificate must carry (the exchanger or the smarthost).
    pub host: &'a str,
    pub tls: Tls,
    pub login: Option<(&'a str, Zeroizing<String>)>,
    pub timeout: Duration,
    /// Certificate authorities trusted besides the public roots.
    pub extra_ca: &'a [rustls::pki_types::CertificateDer<'static>],
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
    Gone,
}

struct Conn {
    s: Stream,
    buf: Vec<u8>,
}

impl Conn {
    fn write(&mut self, b: &[u8]) -> Result<(), Failure> {
        let r = match &mut self.s {
            Stream::Plain(s) => s.write_all(b),
            Stream::Tls(s) => s.write_all(b).and_then(|_| s.flush()),
            Stream::Gone => Err(std::io::ErrorKind::NotConnected.into()),
        };
        r.map_err(|e| Failure::temp(format!("write: {e}")))
    }

    fn line(&mut self) -> Result<String, Failure> {
        loop {
            if let Some(i) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let l: Vec<u8> = self.buf.drain(..i + 2).collect();
                return Ok(String::from_utf8_lossy(&l[..i]).into_owned());
            }
            if self.buf.len() > 64 * 1024 {
                return Err(Failure::temp("an answer line longer than 64 KiB"));
            }
            let mut b = [0u8; 4096];
            let n = match &mut self.s {
                Stream::Plain(s) => s.read(&mut b),
                Stream::Tls(s) => s.read(&mut b),
                Stream::Gone => Err(std::io::ErrorKind::NotConnected.into()),
            }
            .map_err(|e| Failure::temp(format!("read: {e}")))?;
            if n == 0 {
                return Err(Failure::temp("the server closed the connection"));
            }
            self.buf.extend_from_slice(&b[..n]);
        }
    }

    /// A whole reply; the lines of a multi-line one.
    fn reply(&mut self) -> Result<(Reply, Vec<String>), Failure> {
        let mut lines = Vec::new();
        loop {
            let l = self.line()?;
            let code: u16 = l.get(..3).and_then(|c| c.parse().ok()).ok_or_else(|| Failure::temp(format!("not an SMTP answer: {}", l.chars().take(80).collect::<String>())))?;
            let more = l.as_bytes().get(3) == Some(&b'-');
            lines.push(l.get(4..).unwrap_or("").to_string());
            if !more {
                return Ok((Reply { code, text: l }, lines));
            }
        }
    }

    /// How long the next answers may take.
    fn patience(&self, t: Duration) {
        let _ = match &self.s {
            Stream::Plain(s) => s.set_read_timeout(Some(t)),
            Stream::Tls(s) => s.sock.set_read_timeout(Some(t)),
            Stream::Gone => Ok(()),
        };
    }

    fn cmd(&mut self, line: &str) -> Result<(Reply, Vec<String>), Failure> {
        self.write(format!("{line}\r\n").as_bytes())?;
        self.reply()
    }
}

fn tls_wrap(tcp: TcpStream, host: &str, verify: bool, extra_ca: &[rustls::pki_types::CertificateDer<'static>], dane: Option<&[crate::dane::Tlsa]>) -> Result<Stream, Failure> {
    let provider = fndn_tls::provider();
    let b = rustls::ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| Failure::temp(format!("tls: {e}")))?;
    let cfg = if let Some(t) = dane {
        b.dangerous().with_custom_certificate_verifier(Arc::new(crate::dane::Verifier::new(t.to_vec()))).with_no_client_auth()
    } else if verify {
        let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        for c in extra_ca {
            roots.add(c.clone()).map_err(|e| Failure::perm(format!("tls: a trusted CA: {e}")))?;
        }
        b.with_root_certificates(roots).with_no_client_auth()
    } else {
        // opportunistic TLS (RFC 7435) encrypts against a passive reader; it does not authenticate the exchanger
        b.dangerous().with_custom_certificate_verifier(Arc::new(fndn_tls::unverified::AnyCertificate::with(&provider))).with_no_client_auth()
    };
    let name = rustls::pki_types::ServerName::try_from(host.trim_end_matches('.').to_string()).map_err(|e| Failure::perm(format!("tls: {host}: {e}")))?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| Failure::temp(format!("tls: {e}")))?;
    let mut s = rustls::StreamOwned::new(conn, tcp);
    // the handshake now, so a refused certificate is this attempt's answer
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock).map_err(|e| Failure::temp(format!("tls handshake with {host}: {e}")))?;
    }
    Ok(Stream::Tls(Box::new(s)))
}

fn b64(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// The data with every line starting with a dot doubled, CRLF ends, the
/// final `.` line.
pub fn dot_stuff(data: &[u8]) -> Vec<u8> {
    let data = crate::dkim::crlf(data);
    let mut out = Vec::with_capacity(data.len() + 64);
    let mut bol = true;
    for &b in &data {
        if bol && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        bol = b == b'\n';
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// Connects to the first of `addrs` that answers.
pub fn connect(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream, Failure> {
    let mut last = Failure::temp("no address to connect to");
    for a in addrs {
        match TcpStream::connect_timeout(a, timeout) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
                return Ok(s);
            }
            Err(e) => last = Failure::temp(format!("connect {a}: {e}")),
        }
    }
    Err(last)
}

/// What a message asks of the session beyond the addresses: SMTPUTF8,
/// REQUIRETLS, the DSN parameters, a DANE check of the certificate.
#[derive(Debug, Clone, Default)]
pub struct Ext {
    /// The message needs SMTPUTF8 (passed on when the server offers it).
    pub smtputf8: bool,
    /// An address needs SMTPUTF8: without it at the server the message fails (5.6.7).
    pub utf8_addresses: bool,
    /// REQUIRETLS: the server must offer it (it is passed on), else 5.7.30.
    pub require_tls: bool,
    /// DSN RET and ENVID (passed on when the server offers DSN).
    pub ret: String,
    pub envid: String,
    /// Per recipient, in `rcpts`' order: NOTIFY and ORCPT (passed on with DSN).
    pub rcpt_dsn: Vec<(String, String)>,
    /// The exchanger's usable TLSA records: STARTTLS with a certificate matching one.
    pub dane: Option<Vec<crate::dane::Tlsa>>,
}

/// What a session came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    pub results: Vec<RcptResult>,
    /// The answer to the message (`250 … queued as <id>`; empty when no recipient was taken).
    pub answer: String,
    /// The server offered DSN (it took the notices on).
    pub dsn: bool,
    /// The session was encrypted.
    pub tls: bool,
}

/// Sends one message to `rcpts` over `tcp`. The outer error is a failure
/// of the whole attempt (no recipient took it); else each recipient's
/// result.
pub fn send(tcp: TcpStream, s: &Session<'_>, from: &str, rcpts: &[String], data: &[u8]) -> Result<Vec<RcptResult>, Failure> {
    send_reply(tcp, s, from, rcpts, data).map(|(r, _)| r)
}

/// [`send`], and the server's answer to the message (`250 … queued as
/// <id>`; empty when no recipient was taken).
pub fn send_reply(tcp: TcpStream, s: &Session<'_>, from: &str, rcpts: &[String], data: &[u8]) -> Result<(Vec<RcptResult>, String), Failure> {
    send_ext(tcp, s, &Ext::default(), from, rcpts, data).map(|x| (x.results, x.answer))
}

/// xtext (RFC 3461 §4): `+` and `=` and the bytes outside 33–126 as `+XX`.
pub fn xtext(v: &str) -> String {
    v.bytes().map(|b| if (33..=126).contains(&b) && b != b'+' && b != b'=' { (b as char).to_string() } else { format!("+{b:02X}") }).collect()
}

/// [`send`] with what the message asks ([`Ext`]).
pub fn send_ext(tcp: TcpStream, s: &Session<'_>, x: &Ext, from: &str, rcpts: &[String], data: &[u8]) -> Result<Sent, Failure> {
    let mut c = Conn { s: Stream::Plain(tcp), buf: Vec::new() };
    if s.tls == Tls::Implicit {
        let Stream::Plain(t) = std::mem::replace(&mut c.s, Stream::Gone) else { unreachable!() };
        c.s = tls_wrap(t, s.host, true, s.extra_ca, None)?;
    }
    let (greet, _) = c.reply()?;
    if greet.code != 220 {
        return Err(Failure::of_host(&greet, "greeting"));
    }
    let mut ext = ehlo(&mut c, s.helo)?;
    let offers = |ext: &[String], w: &str| ext.iter().any(|l| l.split_whitespace().next().is_some_and(|k| k.eq_ignore_ascii_case(w)));
    let mut encrypted = s.tls == Tls::Implicit;
    let tls_rule = if x.dane.is_some() && s.tls != Tls::Implicit { Tls::Required } else { s.tls };
    match tls_rule {
        Tls::Required | Tls::Opportunistic if offers(&ext, "STARTTLS") => {
            let (r, _) = c.cmd("STARTTLS")?;
            if r.code != 220 {
                if tls_rule == Tls::Required {
                    return Err(Failure::temp(format!("STARTTLS refused: {}", r.text)));
                }
            } else {
                let Stream::Plain(t) = std::mem::replace(&mut c.s, Stream::Gone) else { unreachable!() };
                c.s = tls_wrap(t, s.host, tls_rule == Tls::Required, s.extra_ca, x.dane.as_deref())?;
                c.buf.clear();
                ext = ehlo(&mut c, s.helo)?;
                encrypted = true;
            }
        }
        Tls::Required => return Err(Failure::temp(format!("{} offers no STARTTLS and the delivery requires TLS", s.host))),
        _ => {}
    }
    if let Some((user, pw)) = &s.login {
        if !encrypted {
            return Err(Failure::perm("a login is never sent without TLS"));
        }
        let mechs: Vec<String> = ext.iter().find(|l| l.to_ascii_uppercase().starts_with("AUTH")).map(|l| l.split_whitespace().skip(1).map(|m| m.to_ascii_uppercase()).collect()).unwrap_or_default();
        if mechs.iter().any(|m| m == "PLAIN") {
            let mut raw = Zeroizing::new(Vec::new());
            raw.push(0);
            raw.extend_from_slice(user.as_bytes());
            raw.push(0);
            raw.extend_from_slice(pw.as_bytes());
            let line = Zeroizing::new(format!("AUTH PLAIN {}", b64(&raw)));
            let (r, _) = c.cmd(&line)?;
            if r.code != 235 {
                return Err(Failure::of_host(&r, "the login"));
            }
        } else if mechs.iter().any(|m| m == "LOGIN") {
            let (r, _) = c.cmd("AUTH LOGIN")?;
            if r.code != 334 {
                return Err(Failure::of_host(&r, "the login"));
            }
            let (r, _) = c.cmd(&b64(user.as_bytes()))?;
            if r.code != 334 {
                return Err(Failure::of_host(&r, "the login"));
            }
            let line = Zeroizing::new(b64(pw.as_bytes()));
            let (r, _) = c.cmd(&line)?;
            if r.code != 235 {
                return Err(Failure::of_host(&r, "the login"));
            }
        } else {
            return Err(Failure::temp("the server offers neither AUTH PLAIN nor AUTH LOGIN"));
        }
    }
    let mut params = if offers(&ext, "SIZE") { format!(" SIZE={}", data.len()) } else { String::new() };
    if x.require_tls {
        if !encrypted || !offers(&ext, "REQUIRETLS") {
            let _ = c.cmd("QUIT");
            return Err(Failure::perm(format!("5.7.30 REQUIRETLS: {} does not offer REQUIRETLS over a verified TLS session", s.host)));
        }
        params.push_str(" REQUIRETLS");
    }
    if x.smtputf8 {
        if offers(&ext, "SMTPUTF8") {
            params.push_str(" SMTPUTF8");
        } else if x.utf8_addresses {
            let _ = c.cmd("QUIT");
            return Err(Failure::perm(format!("5.6.7 {} does not offer SMTPUTF8 and an address of the message is UTF-8", s.host)));
        }
    }
    let dsn = offers(&ext, "DSN");
    if dsn {
        if !x.ret.is_empty() {
            params.push_str(&format!(" RET={}", x.ret.to_ascii_uppercase()));
        }
        if !x.envid.is_empty() {
            params.push_str(&format!(" ENVID={}", xtext(&x.envid)));
        }
    }
    let (r, _) = c.cmd(&format!("MAIL FROM:<{from}>{params}"))?;
    if r.code != 250 {
        return Err(Failure::of(&r, "MAIL FROM"));
    }
    let mut results = Vec::new();
    for (i, to) in rcpts.iter().enumerate() {
        let mut rp = String::new();
        if let (true, Some((notify, orcpt))) = (dsn, x.rcpt_dsn.get(i)) {
            if !notify.is_empty() {
                rp.push_str(&format!(" NOTIFY={}", notify.to_ascii_uppercase()));
            }
            if !orcpt.is_empty() {
                rp.push_str(&format!(" ORCPT={orcpt}"));
            }
        }
        let (r, _) = c.cmd(&format!("RCPT TO:<{to}>{rp}"))?;
        results.push(match r.code {
            250 | 251 => RcptResult::Accepted,
            c if c >= 500 => RcptResult::Permanent(r.text),
            _ => RcptResult::Temporary(r.text),
        });
    }
    if !results.contains(&RcptResult::Accepted) {
        let _ = c.cmd("QUIT");
        return Ok(Sent { results, answer: String::new(), dsn, tls: encrypted });
    }
    let (r, _) = c.cmd("DATA")?;
    if r.code != 354 {
        return Err(Failure::of(&r, "DATA"));
    }
    c.write(&dot_stuff(data))?;
    // The final dot is out. Many servers scan the message before they answer: they get longer for this answer than for
    // the others, and one that stays away leaves open whether they took it (RFC 5321 § 4.5.3.2.6, RFC 1047)
    c.patience(s.timeout * 5);
    let (r, _) = c.reply().map_err(|f| Failure { unsure: true, why: format!("the message was sent, its answer did not come: {}", f.why), ..f })?;
    if r.code != 250 {
        return Err(Failure::of(&r, "the message"));
    }
    let _ = c.cmd("QUIT");
    Ok(Sent { results, answer: r.text, dsn, tls: encrypted })
}

fn ehlo(c: &mut Conn, helo: &str) -> Result<Vec<String>, Failure> {
    let (r, lines) = c.cmd(&format!("EHLO {helo}"))?;
    if r.code == 250 {
        return Ok(lines.into_iter().skip(1).collect());
    }
    let (r, _) = c.cmd(&format!("HELO {helo}"))?;
    if r.code != 250 {
        return Err(Failure::of_host(&r, "HELO"));
    }
    Ok(Vec::new())
}

/// Asks a server for its greeting and EHLO only (the health check of a
/// smarthost, the listener's own check): the EHLO line on success.
pub fn probe(addrs: &[SocketAddr], helo: &str, timeout: Duration) -> Result<String, String> {
    let tcp = connect(addrs, timeout).map_err(|f| f.why)?;
    let mut c = Conn { s: Stream::Plain(tcp), buf: Vec::new() };
    let (g, _) = c.reply().map_err(|f| f.why)?;
    if g.code != 220 {
        return Err(format!("greeting: {}", g.text));
    }
    let (r, _) = c.cmd(&format!("EHLO {helo}")).map_err(|f| f.why)?;
    let _ = c.cmd("QUIT");
    if r.code == 250 {
        Ok(r.text)
    } else {
        Err(format!("EHLO: {}", r.text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dots_are_doubled_and_the_end_marked() {
        assert_eq!(dot_stuff(b"a\n.b\r\n..c"), b"a\r\n..b\r\n...c\r\n.\r\n");
        assert_eq!(dot_stuff(b".\r\n"), b"..\r\n.\r\n");
    }
}
