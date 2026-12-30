//! A THROW-AWAY SMTP SERVER for the tests (feature `testkit`): the
//! stand-in of a recipient's exchanger (direct delivery) or of a mail
//! provider's smarthost (STARTTLS with a test CA, AUTH PLAIN/LOGIN with a
//! login it is told). It keeps what it was given in memory; it answers a
//! recipient by a rule the test sets (`451 …` once, `550 …`). It never
//! sends anything anywhere.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::Engine as _;

/// One message the sink took.
#[derive(Debug, Clone)]
pub struct Got {
    pub from: String,
    pub rcpts: Vec<String>,
    pub data: Vec<u8>,
    pub tls: bool,
    pub login: Option<String>,
    /// MAIL FROM's parameters as sent.
    pub mail_params: String,
    /// RCPT TO's parameters, per taken recipient.
    pub rcpt_params: Vec<String>,
}

/// The answer the sink gives a recipient (`None` = 250).
pub type RcptRule = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// How the sink behaves.
#[derive(Clone, Default)]
pub struct Rules {
    /// Offer STARTTLS with this server configuration.
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// Ask a login: (user, password); a wrong one is 535.
    pub login: Option<(String, String)>,
    /// The answer to a recipient (`None` = 250).
    pub rcpt: Option<RcptRule>,
    /// Further EHLO keywords (SMTPUTF8, DSN, REQUIRETLS).
    pub ext: Vec<String>,
    /// Another greeting than 220 (`421 … busy`): the session ends after it.
    pub greet: Option<String>,
    /// Take the message and end the session without an answer to it.
    pub silent_after_data: bool,
}

/// A running sink.
pub struct Sink {
    pub addr: SocketAddr,
    pub got: Arc<Mutex<Vec<Got>>>,
}

impl Sink {
    pub fn start(rules: Rules) -> Sink {
        Sink::start_at(SocketAddr::from(([127, 0, 0, 1], 0)), rules)
    }

    /// [`Sink::start`] at an address of the loopback (a second exchanger on the first one's port).
    pub fn start_at(at: SocketAddr, rules: Rules) -> Sink {
        let l = TcpListener::bind(at).expect("a loopback port");
        let addr = l.local_addr().unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let g = got.clone();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let (r, g) = (rules.clone(), g.clone());
                std::thread::spawn(move || {
                    let _ = session(s, &r, &g);
                });
            }
        });
        Sink { addr, got }
    }

    /// The messages so far.
    pub fn messages(&self) -> Vec<Got> {
        self.got.lock().unwrap().clone()
    }

    /// Waits up to `secs` for `n` messages.
    pub fn wait(&self, n: usize, secs: u64) -> Vec<Got> {
        let t = std::time::Instant::now();
        while self.messages().len() < n && t.elapsed().as_secs() < secs {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        self.messages()
    }
}

enum S {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl Read for S {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            S::Plain(s) => s.read(b),
            S::Tls(s) => s.read(b),
        }
    }
}

impl Write for S {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            S::Plain(s) => s.write(b),
            S::Tls(s) => s.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            S::Plain(s) => s.flush(),
            S::Tls(s) => s.flush(),
        }
    }
}

fn session(tcp: TcpStream, rules: &Rules, got: &Mutex<Vec<Got>>) -> std::io::Result<()> {
    tcp.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let mut r = BufReader::new(S::Plain(tcp));
    let say = |r: &mut BufReader<S>, l: &str| -> std::io::Result<()> {
        r.get_mut().write_all(format!("{l}\r\n").as_bytes())?;
        r.get_mut().flush()
    };
    if let Some(g) = &rules.greet {
        say(&mut r, g)?;
        return Ok(());
    }
    say(&mut r, "220 sink.test ESMTP")?;
    let (mut tls, mut login, mut from, mut rcpts) = (false, None::<String>, String::new(), Vec::<String>::new());
    let (mut mail_params, mut rcpt_params) = (String::new(), Vec::<String>::new());
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let line = line.trim_end().to_string();
        let up = line.to_ascii_uppercase();
        if up.starts_with("EHLO") {
            let mut ext = vec!["250-sink.test".to_string(), "250-SIZE 10485760".into()];
            if rules.tls.is_some() && !tls {
                ext.push("250-STARTTLS".into());
            }
            if rules.login.is_some() && tls {
                ext.push("250-AUTH PLAIN LOGIN".into());
            }
            for k in &rules.ext {
                ext.push(format!("250-{k}"));
            }
            ext.push("250 8BITMIME".into());
            say(&mut r, &ext.join("\r\n"))?;
        } else if up == "STARTTLS" && rules.tls.is_some() && !tls {
            say(&mut r, "220 go ahead")?;
            // the socket again (a second descriptor): the plain reader goes, the connection stays
            let t = r.get_ref_tcp()?;
            let conn = rustls::ServerConnection::new(rules.tls.clone().unwrap()).map_err(std::io::Error::other)?;
            r = BufReader::new(S::Tls(Box::new(rustls::StreamOwned::new(conn, t))));
            tls = true;
        } else if up.starts_with("AUTH PLAIN") {
            let raw = base64::engine::general_purpose::STANDARD.decode(line.split_whitespace().nth(2).unwrap_or("")).unwrap_or_default();
            let parts: Vec<String> = raw.split(|b| *b == 0).map(|p| String::from_utf8_lossy(p).into_owned()).collect();
            let ok = rules.login.as_ref().is_some_and(|(u, p)| parts.len() == 3 && &parts[1] == u && &parts[2] == p);
            if ok {
                login = Some(parts[1].clone());
                say(&mut r, "235 2.7.0 ok")?;
            } else {
                say(&mut r, "535 5.7.8 authentication failed")?;
            }
        } else if up.starts_with("MAIL FROM:") {
            if rules.login.is_some() && login.is_none() {
                say(&mut r, "530 5.7.0 authentication required")?;
                continue;
            }
            from = line[10..].trim().trim_start_matches('<').split('>').next().unwrap_or("").to_string();
            mail_params = line[10..].split_once('>').map(|(_, p)| p.trim().to_string()).unwrap_or_default();
            rcpts.clear();
            rcpt_params.clear();
            say(&mut r, "250 ok")?;
        } else if up.starts_with("RCPT TO:") {
            let a = line[8..].trim().trim_start_matches('<').split('>').next().unwrap_or("").to_string();
            match rules.rcpt.as_ref().and_then(|f| f(&a)) {
                Some(answer) => say(&mut r, &answer)?,
                None => {
                    rcpts.push(a);
                    rcpt_params.push(line[8..].split_once('>').map(|(_, p)| p.trim().to_string()).unwrap_or_default());
                    say(&mut r, "250 ok")?;
                }
            }
        } else if up == "DATA" {
            say(&mut r, "354 go")?;
            let mut data = Vec::new();
            loop {
                let mut l = Vec::new();
                if r.read_until(b'\n', &mut l)? == 0 {
                    return Ok(());
                }
                if l == b".\r\n" {
                    break;
                }
                data.extend_from_slice(if l.starts_with(b"..") { &l[1..] } else { &l });
            }
            got.lock().unwrap().push(Got { from: from.clone(), rcpts: std::mem::take(&mut rcpts), data, tls, login: login.clone(), mail_params: mail_params.clone(), rcpt_params: std::mem::take(&mut rcpt_params) });
            if rules.silent_after_data {
                return Ok(());
            }
            say(&mut r, "250 2.0.0 taken")?;
        } else if up == "QUIT" {
            say(&mut r, "221 bye")?;
            return Ok(());
        } else {
            say(&mut r, "250 ok")?;
        }
    }
}

trait TcpOf {
    fn get_ref_tcp(&self) -> std::io::Result<TcpStream>;
}

impl TcpOf for BufReader<S> {
    fn get_ref_tcp(&self) -> std::io::Result<TcpStream> {
        match self.get_ref() {
            S::Plain(t) => t.try_clone(),
            S::Tls(t) => t.sock.try_clone(),
        }
    }
}

/// A server configuration from a PEM certificate chain and its key (the
/// test CA's leaf for `localhost` / 127.0.0.1).
pub fn server_config(cert_pem: &std::path::Path, key_pem: &std::path::Path) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_file_iter(cert_pem).unwrap().map(|c| c.unwrap()).collect();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(key_pem).unwrap();
    Arc::new(rustls::ServerConfig::builder_with_provider(fndn_tls::provider()).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(certs, key).unwrap())
}

/// A THROW-AWAY HTTPS SERVER (an MTA-STS policy host's stand-in): every GET
/// is answered 200 `text/plain` with `body`; the connection closes.
pub fn https_standin(tls: Arc<rustls::ServerConfig>, body: String) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let (tls, body) = (tls.clone(), body.clone());
            std::thread::spawn(move || {
                let Ok(conn) = rustls::ServerConnection::new(tls) else { return };
                let mut t = rustls::StreamOwned::new(conn, s);
                let mut req = Vec::new();
                let mut b = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match t.read(&mut b) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&b[..n]),
                    }
                }
                let _ = t.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
                t.conn.send_close_notify();
                let _ = t.flush();
            });
        }
    });
    addr
}
