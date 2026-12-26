//! THE MX LOOKUP of direct delivery: a small DNS client (RFC 1035) over
//! UDP, TCP when the answer is truncated, to the system's resolvers
//! (`/etc/resolv.conf`) or the ones `mail.dns.resolver` names. It asks MX, A,
//! AAAA and TXT; it follows nothing else (a CNAME in an answer is read
//! through: the records of the name it points to are in the same answer).
//!
//! RFC 5321 §5.1: the exchangers by preference; no MX = the domain's own
//! address (implicit MX); a null MX (`0 .`, RFC 7505) = the domain takes no
//! mail, a permanent failure; a domain that does not exist = permanent.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

pub const T_A: u16 = 1;
pub const T_CNAME: u16 = 5;
pub const T_MX: u16 = 15;
pub const T_TXT: u16 = 16;
pub const T_AAAA: u16 = 28;
pub const T_PTR: u16 = 12;
pub const T_TLSA: u16 = 52;

/// What a lookup answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The records' data (MX: preference and host; A/AAAA: an address; TXT: the joined strings).
    Records(Vec<Rdata>),
    /// The name exists, no record of the type.
    NoData,
    /// The name does not exist.
    NxDomain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rdata {
    Mx(u16, String),
    Ip(IpAddr),
    Txt(String),
    /// A PTR (or other name) record's target, without the final dot.
    Name(String),
    /// A TLSA record (RFC 6698): usage, selector, matching type, data.
    Tlsa(u8, u8, u8, Vec<u8>),
}

/// Where the exchangers of a domain are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exchangers {
    /// Host names by preference (the implicit MX: the domain itself).
    Hosts(Vec<String>),
    /// A null MX or a domain that does not exist: the reason.
    None(String),
}

/// A resolver: its servers and its timeout.
#[derive(Debug, Clone)]
pub struct Resolver {
    pub servers: Vec<SocketAddr>,
    pub timeout: Duration,
}

impl Resolver {
    /// `servers` (`ip` or `ip:port`), else the `nameserver` lines of
    /// `/etc/resolv.conf`, else 127.0.0.1.
    pub fn new(servers: &[String], timeout: Duration) -> Result<Resolver, String> {
        let mut out = Vec::new();
        let given: Vec<String> = if servers.is_empty() {
            std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default().lines().filter_map(|l| l.trim().strip_prefix("nameserver").map(|s| s.trim().to_string())).collect()
        } else {
            servers.to_vec()
        };
        for s in &given {
            let a = s.parse::<SocketAddr>().or_else(|_| s.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53))).map_err(|_| format!("resolver {s}: an address is <ip> or <ip>:<port>"))?;
            out.push(a);
        }
        if out.is_empty() {
            out.push("127.0.0.1:53".parse().unwrap());
        }
        Ok(Resolver { servers: out, timeout })
    }

    /// Asks `name` for records of `qtype`; the first server that answers.
    pub fn query(&self, name: &str, qtype: u16) -> Result<Answer, String> {
        self.query_sec(name, qtype, false).map(|(a, _)| a)
    }

    /// [`Resolver::query`] with the DNSSEC OK bit when `dnssec`: the answer
    /// and whether the resolver says it validated it (the AD bit) — what
    /// DANE trusts of a validating resolver (`mail.dns.resolver`, the node's own).
    pub fn query_sec(&self, name: &str, qtype: u16, dnssec: bool) -> Result<(Answer, bool), String> {
        let mut last = String::from("no resolver");
        for s in &self.servers {
            match self.ask(*s, name, qtype, dnssec) {
                Ok(a) => return Ok(a),
                Err(e) => last = format!("{s}: {e}"),
            }
        }
        Err(last)
    }

    fn ask(&self, server: SocketAddr, name: &str, qtype: u16, dnssec: bool) -> Result<(Answer, bool), String> {
        let mut idb = [0u8; 2];
        let _ = aws_lc_rs::rand::fill(&mut idb);
        let id = u16::from_be_bytes(idb);
        let mut q = encode_query(id, name, qtype)?;
        if dnssec {
            // EDNS0 OPT: 4096 octets over UDP, the DO bit
            q[11] = 1;
            q.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
        }
        let bind = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let sock = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(self.timeout)).map_err(|e| e.to_string())?;
        sock.send_to(&q, server).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4096];
        let deadline = std::time::Instant::now() + self.timeout;
        loop {
            let (n, from) = sock.recv_from(&mut buf).map_err(|e| format!("no answer: {e}"))?;
            if from.ip() != server.ip() || n < 12 || u16::from_be_bytes([buf[0], buf[1]]) != id {
                if std::time::Instant::now() > deadline {
                    return Err("no answer".into());
                }
                continue;
            }
            if buf[2] & 0x02 != 0 {
                return self.ask_tcp(server, &q, id, qtype);
            }
            return decode_answer(&buf[..n], id, qtype).map(|a| (a, buf[3] & 0x20 != 0));
        }
    }

    fn ask_tcp(&self, server: SocketAddr, q: &[u8], id: u16, qtype: u16) -> Result<(Answer, bool), String> {
        let mut s = TcpStream::connect_timeout(&server, self.timeout).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(self.timeout)).map_err(|e| e.to_string())?;
        let mut m = (q.len() as u16).to_be_bytes().to_vec();
        m.extend_from_slice(q);
        s.write_all(&m).map_err(|e| e.to_string())?;
        let mut l = [0u8; 2];
        s.read_exact(&mut l).map_err(|e| e.to_string())?;
        let mut b = vec![0u8; u16::from_be_bytes(l) as usize];
        s.read_exact(&mut b).map_err(|e| e.to_string())?;
        let ad = b.get(3).is_some_and(|f| f & 0x20 != 0);
        decode_answer(&b, id, qtype).map(|a| (a, ad))
    }

    /// The exchangers of `domain` and whether the MX answer is DNSSEC-validated.
    pub fn exchangers_sec(&self, domain: &str) -> Result<(Exchangers, bool), String> {
        let (a, ad) = self.query_sec(domain, T_MX, true)?;
        Ok((exchangers_of(domain, a), ad))
    }

    /// The TLSA records of `host`'s port (`_<port>._tcp.<host>`) and whether
    /// they are DNSSEC-validated.
    pub fn tlsa(&self, host: &str, port: u16) -> Result<(Vec<Rdata>, bool), String> {
        let (a, ad) = self.query_sec(&format!("_{port}._tcp.{}", host.trim_end_matches('.')), T_TLSA, true)?;
        Ok((
            match a {
                Answer::Records(r) => r.into_iter().filter(|d| matches!(d, Rdata::Tlsa(..))).collect(),
                _ => Vec::new(),
            },
            ad,
        ))
    }

    /// The exchangers of `domain` (RFC 5321 §5.1, RFC 7505).
    pub fn exchangers(&self, domain: &str) -> Result<Exchangers, String> {
        Ok(exchangers_of(domain, self.query(domain, T_MX)?))
    }

    /// The addresses of `host`: an IP literal itself, else A and AAAA (IPv4
    /// first), else the system's lookup.
    pub fn addresses(&self, host: &str, port: u16) -> Vec<SocketAddr> {
        if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            return vec![SocketAddr::new(ip, port)];
        }
        let mut out = Vec::new();
        for t in [T_A, T_AAAA] {
            if let Ok(Answer::Records(r)) = self.query(host, t) {
                out.extend(r.into_iter().filter_map(|d| if let Rdata::Ip(ip) = d { Some(SocketAddr::new(ip, port)) } else { None }));
            }
        }
        if out.is_empty() {
            use std::net::ToSocketAddrs;
            out.extend((host, port).to_socket_addrs().into_iter().flatten());
        }
        out
    }

    /// The TXT records of `name` (each record's strings joined).
    /// The reverse names of an address (PTR), without the final dot.
    pub fn ptr(&self, ip: IpAddr) -> Result<Vec<String>, String> {
        Ok(match self.query(&reverse_name(ip), T_PTR)? {
            Answer::Records(r) => r.into_iter().filter_map(|d| if let Rdata::Name(n) = d { Some(n.trim_end_matches('.').to_ascii_lowercase()) } else { None }).collect(),
            _ => Vec::new(),
        })
    }

    /// The A and AAAA addresses of `host` from the resolver (no system fallback).
    pub fn ips(&self, host: &str) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for t in [T_A, T_AAAA] {
            if let Ok(Answer::Records(r)) = self.query(host, t) {
                out.extend(r.into_iter().filter_map(|d| if let Rdata::Ip(i) = d { Some(i) } else { None }));
            }
        }
        out
    }

    pub fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        Ok(match self.query(name, T_TXT)? {
            Answer::Records(r) => r.into_iter().filter_map(|d| if let Rdata::Txt(t) = d { Some(t) } else { None }).collect(),
            _ => Vec::new(),
        })
    }
}

/// The exchangers an MX answer names (RFC 5321 §5.1, RFC 7505).
fn exchangers_of(domain: &str, a: Answer) -> Exchangers {
    match a {
        Answer::NxDomain => Exchangers::None(format!("the domain {domain} does not exist")),
        Answer::NoData => Exchangers::Hosts(vec![domain.to_string()]),
        Answer::Records(r) => {
            let mut mx: Vec<(u16, String)> = r.into_iter().filter_map(|d| if let Rdata::Mx(p, h) = d { Some((p, h)) } else { None }).collect();
            if mx.len() == 1 && (mx[0].1.is_empty() || mx[0].1 == ".") {
                return Exchangers::None(format!("{domain} takes no mail (null MX)"));
            }
            mx.retain(|(_, h)| !h.is_empty() && h != ".");
            mx.sort();
            Exchangers::Hosts(mx.into_iter().map(|(_, h)| h).collect())
        }
    }
}

/// Writes a name in DNS labels.
pub fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<(), String> {
    for l in name.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
        if l.len() > 63 {
            return Err(format!("{name}: a label is at most 63 characters"));
        }
        out.push(l.len() as u8);
        out.extend_from_slice(l.as_bytes());
    }
    out.push(0);
    Ok(())
}

/// A query: one question, recursion desired.
pub fn encode_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    encode_name(name, &mut q)?;
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    Ok(q)
}

/// Reads a (possibly compressed) name at `pos`; the position after it.
pub fn read_name(m: &[u8], mut pos: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut end = None;
    let mut hops = 0;
    loop {
        let len = *m.get(pos).ok_or("a name runs past the message")? as usize;
        if len & 0xC0 == 0xC0 {
            let b = *m.get(pos + 1).ok_or("a pointer runs past the message")? as usize;
            end.get_or_insert(pos + 2);
            pos = ((len & 0x3F) << 8) | b;
            hops += 1;
            if hops > 32 {
                return Err("a name's pointers loop".into());
            }
            continue;
        }
        if len == 0 {
            return Ok((labels.join("."), end.unwrap_or(pos + 1)));
        }
        let l = m.get(pos + 1..pos + 1 + len).ok_or("a label runs past the message")?;
        labels.push(String::from_utf8_lossy(l).to_ascii_lowercase());
        pos += 1 + len;
    }
}

/// Decodes an answer to a query of `qtype` with `id`.
pub fn decode_answer(m: &[u8], id: u16, qtype: u16) -> Result<Answer, String> {
    if m.len() < 12 || u16::from_be_bytes([m[0], m[1]]) != id {
        return Err("an answer to another question".into());
    }
    let rcode = m[3] & 0x0F;
    match rcode {
        0 => {}
        3 => return Ok(Answer::NxDomain),
        2 => return Err("the resolver failed (SERVFAIL)".into()),
        5 => return Err("the resolver refused (REFUSED)".into()),
        n => return Err(format!("the resolver answered rcode {n}")),
    }
    let qd = u16::from_be_bytes([m[4], m[5]]) as usize;
    let an = u16::from_be_bytes([m[6], m[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = read_name(m, pos)?.1 + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        let (_, p) = read_name(m, pos)?;
        let h = m.get(p..p + 10).ok_or("a record runs past the message")?;
        let rtype = u16::from_be_bytes([h[0], h[1]]);
        let rdlen = u16::from_be_bytes([h[8], h[9]]) as usize;
        let rd = p + 10;
        let data = m.get(rd..rd + rdlen).ok_or("a record's data runs past the message")?;
        if rtype == qtype {
            match rtype {
                T_MX if rdlen >= 3 => out.push(Rdata::Mx(u16::from_be_bytes([data[0], data[1]]), read_name(m, rd + 2)?.0)),
                T_PTR => out.push(Rdata::Name(read_name(m, rd)?.0)),
                T_TLSA if rdlen >= 3 => out.push(Rdata::Tlsa(data[0], data[1], data[2], data[3..].to_vec())),
                T_A if rdlen == 4 => out.push(Rdata::Ip(IpAddr::from([data[0], data[1], data[2], data[3]]))),
                T_AAAA if rdlen == 16 => out.push(Rdata::Ip(IpAddr::from(<[u8; 16]>::try_from(data).unwrap()))),
                T_TXT => {
                    let mut t = String::new();
                    let mut i = 0;
                    while i < data.len() {
                        let l = data[i] as usize;
                        t.push_str(&String::from_utf8_lossy(data.get(i + 1..i + 1 + l).ok_or("a TXT string runs past its record")?));
                        i += 1 + l;
                    }
                    out.push(Rdata::Txt(t));
                }
                _ => {}
            }
        }
        pos = rd + rdlen;
    }
    Ok(if out.is_empty() { Answer::NoData } else { Answer::Records(out) })
}

/// The name a PTR question asks for an address (in-addr.arpa, ip6.arpa).
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(a) => {
            let nibbles: Vec<String> = a.octets().iter().rev().flat_map(|b| [format!("{:x}", b & 0xF), format!("{:x}", b >> 4)]).collect();
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    }
}

/// Builds an answer (for the stand-in resolvers of the tests): the
/// question echoed, `records` as answers (`None` = NXDOMAIN).
pub fn encode_answer(query: &[u8], records: Option<&[Rdata]>) -> Vec<u8> {
    encode_answer_ad(query, records, false)
}

/// [`encode_answer`] with the AD bit (a validating resolver's "secure").
pub fn encode_answer_ad(query: &[u8], records: Option<&[Rdata]>, ad: bool) -> Vec<u8> {
    let (_, qend) = read_name(query, 12).unwrap_or((String::new(), query.len().saturating_sub(4)));
    let question = &query[12..(qend + 4).min(query.len())];
    let mut m = Vec::new();
    m.extend_from_slice(&query[0..2]);
    m.push(0x81);
    m.push(if records.is_none() { 0x83 } else { 0x80 } | if ad { 0x20 } else { 0 });
    m.extend_from_slice(&[0, 1]);
    m.extend_from_slice(&(records.map(|r| r.len()).unwrap_or(0) as u16).to_be_bytes());
    m.extend_from_slice(&[0, 0, 0, 0]);
    m.extend_from_slice(question);
    for r in records.unwrap_or(&[]) {
        m.extend_from_slice(&[0xC0, 12]);
        let (t, data) = match r {
            Rdata::Mx(p, h) => {
                let mut d = p.to_be_bytes().to_vec();
                let _ = encode_name(h, &mut d);
                (T_MX, d)
            }
            Rdata::Ip(IpAddr::V4(a)) => (T_A, a.octets().to_vec()),
            Rdata::Ip(IpAddr::V6(a)) => (T_AAAA, a.octets().to_vec()),
            Rdata::Txt(s) => {
                let mut d = Vec::new();
                for c in s.as_bytes().chunks(255) {
                    d.push(c.len() as u8);
                    d.extend_from_slice(c);
                }
                (T_TXT, d)
            }
            Rdata::Name(h) => {
                let mut d = Vec::new();
                let _ = encode_name(h, &mut d);
                (T_PTR, d)
            }
            Rdata::Tlsa(u, s, t, x) => {
                let mut d = vec![*u, *s, *t];
                d.extend_from_slice(x);
                (T_TLSA, d)
            }
        };
        m.extend_from_slice(&t.to_be_bytes());
        m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        m.extend_from_slice(&(data.len() as u16).to_be_bytes());
        m.extend_from_slice(&data);
    }
    m
}

/// A stand-in resolver for tests: answers from `lookup(name, qtype)` on a
/// loopback UDP port until the process ends. Returns its address.
pub fn standin(lookup: impl Fn(&str, u16) -> Option<Vec<Rdata>> + Send + 'static) -> SocketAddr {
    standin_ad(move |n, t| lookup(n, t).map(|r| (r, false)))
}

/// A stand-in VALIDATING resolver: `lookup` says the records and whether
/// they are secure (the AD bit) — DANE's tests.
pub fn standin_ad(lookup: impl Fn(&str, u16) -> Option<(Vec<Rdata>, bool)> + Send + 'static) -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").expect("a loopback UDP port");
    let addr = s.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut b = [0u8; 1500];
        while let Ok((n, from)) = s.recv_from(&mut b) {
            let q = &b[..n];
            let Ok((name, end)) = read_name(q, 12) else { continue };
            let qtype = q.get(end..end + 2).map(|t| u16::from_be_bytes([t[0], t[1]])).unwrap_or(0);
            let a = match lookup(&name, qtype) {
                Some((r, ad)) => encode_answer_ad(q, Some(&r), ad),
                None => encode_answer(q, None),
            };
            let _ = s.send_to(&a, from);
        }
    });
    addr
}

#[cfg(test)]
mod tests {
    #[test]
    fn reverse_names_and_ptr() {
        assert_eq!(reverse_name("192.0.2.10".parse().unwrap()), "10.2.0.192.in-addr.arpa");
        assert!(reverse_name("2001:db8::1".parse().unwrap()).starts_with("1.0.0.0.0.0.0.0."));
        assert!(reverse_name("2001:db8::1".parse().unwrap()).ends_with(".8.b.d.0.1.0.0.2.ip6.arpa"));
        let a = standin(|n, t| match (n, t) {
            ("10.2.0.192.in-addr.arpa", T_PTR) => Some(vec![Rdata::Name("relay.example.net".into())]),
            ("relay.example.net", T_A) => Some(vec![Rdata::Ip("192.0.2.10".parse().unwrap())]),
            _ => None,
        });
        let r = Resolver::new(&[a.to_string()], Duration::from_secs(2)).unwrap();
        assert_eq!(r.ips("relay.example.net"), vec!["192.0.2.10".parse::<IpAddr>().unwrap()]);
        assert_eq!(r.ptr("192.0.2.10".parse().unwrap()).unwrap(), vec!["relay.example.net".to_string()]);
        assert!(r.ptr("192.0.2.11".parse().unwrap()).unwrap().is_empty());
    }

    use super::*;

    fn resolver() -> Resolver {
        let addr = standin(|name, t| match (name, t) {
            ("example.org", T_MX) => Some(vec![Rdata::Mx(20, "mx2.example.org".into()), Rdata::Mx(10, "mx1.example.org".into())]),
            ("mx1.example.org", T_A) => Some(vec![Rdata::Ip("127.0.0.1".parse().unwrap())]),
            ("mx1.example.org", T_AAAA) | ("plain.example.org", T_MX) | ("plain.example.org", T_AAAA) => Some(vec![]),
            ("plain.example.org", T_A) => Some(vec![Rdata::Ip("192.0.2.7".parse().unwrap())]),
            ("nomail.example.org", T_MX) => Some(vec![Rdata::Mx(0, "".into())]),
            ("example.org", T_TXT) => Some(vec![Rdata::Txt("v=spf1 -all".into()), Rdata::Txt("x".repeat(300))]),
            _ => None,
        });
        Resolver::new(&[addr.to_string()], Duration::from_secs(2)).unwrap()
    }

    #[test]
    fn exchangers_by_preference_implicit_null_and_nonexistent() {
        let r = resolver();
        assert_eq!(r.exchangers("example.org").unwrap(), Exchangers::Hosts(vec!["mx1.example.org".into(), "mx2.example.org".into()]));
        assert_eq!(r.exchangers("plain.example.org").unwrap(), Exchangers::Hosts(vec!["plain.example.org".into()]));
        assert!(matches!(r.exchangers("nomail.example.org").unwrap(), Exchangers::None(w) if w.contains("null MX")));
        assert!(matches!(r.exchangers("gone.example.org").unwrap(), Exchangers::None(w) if w.contains("does not exist")));
        assert_eq!(r.addresses("mx1.example.org", 2525), vec!["127.0.0.1:2525".parse().unwrap()]);
        assert_eq!(r.addresses("192.0.2.1", 25), vec!["192.0.2.1:25".parse().unwrap()]);
        let t = r.txt("example.org").unwrap();
        assert_eq!(t[0], "v=spf1 -all");
        assert_eq!(t[1].len(), 300, "a long TXT is its strings joined");
    }

    #[test]
    fn a_resolver_that_does_not_answer_is_an_error_not_an_empty_answer() {
        let r = Resolver::new(&["127.0.0.1:9".into()], Duration::from_millis(300)).unwrap();
        assert!(r.exchangers("example.org").is_err());
    }

    #[test]
    fn compressed_names_and_loops() {
        let q = encode_query(7, "a.example.org", T_MX).unwrap();
        let a = encode_answer(&q, Some(&[Rdata::Mx(5, "mx.example.org".into())]));
        assert_eq!(decode_answer(&a, 7, T_MX).unwrap(), Answer::Records(vec![Rdata::Mx(5, "mx.example.org".into())]));
        let mut looped = vec![0u8; 12];
        looped.extend_from_slice(&[0xC0, 12]);
        assert!(read_name(&looped, 12).unwrap_err().contains("loop"));
        assert!(read_name(&[0u8; 13][..], 14).is_err());
        assert!(decode_answer(&a, 8, T_MX).is_err());
    }

    #[test]
    fn tlsa_records_and_the_ad_bit() {
        let a = standin_ad(|n, t| match (n, t) {
            ("_25._tcp.mx.example.net", T_TLSA) => Some((vec![Rdata::Tlsa(3, 1, 1, vec![7; 32])], true)),
            ("example.net", T_MX) => Some((vec![Rdata::Mx(10, "mx.example.net".into())], true)),
            ("_25._tcp.mx.example.com", T_TLSA) => Some((vec![Rdata::Tlsa(3, 1, 1, vec![7; 32])], false)),
            _ => None,
        });
        let r = Resolver::new(&[a.to_string()], Duration::from_secs(2)).unwrap();
        assert_eq!(r.tlsa("mx.example.net", 25).unwrap(), (vec![Rdata::Tlsa(3, 1, 1, vec![7; 32])], true));
        assert!(!r.tlsa("mx.example.com", 25).unwrap().1);
        assert_eq!(r.exchangers_sec("example.net").unwrap(), (Exchangers::Hosts(vec!["mx.example.net".into()]), true));
    }
}
