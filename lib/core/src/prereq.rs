//! THE PREREQUISITES OF DIRECT DELIVERY — what `aoex mail show status` says
//! before direct mode is a good idea (until they hold, the provider is the
//! way): the node reaches other exchangers on port 25, the HELO name's
//! addresses have it as their reverse name (PTR), and the sender domain's
//! SPF record names the node (`a:<helo>` or its addresses).
//!
//! The port-25 probe (connect, greeting, EHLO, QUIT — never a message) runs
//! ON DEMAND only: at `set delivery --mode direct` and at `test delivery
//! --probe-port-25 true`. Its result is kept in `$AO_DATA/mail/probe-25.json`
//! with its time; `show status` shows that, or "not checked yet".

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::{Delivery, Paths, Settings};
use crate::dns::{Exchangers, Resolver};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub said: String,
}

/// Every prerequisite: PTR and SPF looked up now; port 25 probed now when
/// `probe` (and the result stored in `paths`' probe file), else the last
/// stored result.
pub fn direct(paths: &Paths, settings: &Settings, d: &Delivery, probe: bool) -> Vec<Check> {
    let t = Duration::from_secs(settings.timeout_secs.min(5));
    let r = match Resolver::new(&settings.resolver, t) {
        Ok(r) => r,
        Err(e) => return vec![Check { name: "resolver", ok: false, said: e }],
    };
    let ips = r.ips(&settings.helo);
    let port25 = if probe { probe_port_25(paths, settings) } else { last_probe(paths) };
    vec![port25, ptr(settings, &r, &ips), spf(settings, d, &r, &ips)]
}

/// The stored probe result.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    at: String,
    ok: bool,
    said: String,
}

/// Probes port 25 now (EHLO + QUIT, never a message) and stores the result.
pub fn probe_port_25(paths: &Paths, s: &Settings) -> Check {
    let t = Duration::from_secs(s.timeout_secs.min(5));
    let c = match Resolver::new(&s.resolver, t) {
        Ok(r) => outbound(s, &r, t),
        Err(e) => Check { name: "outbound-25", ok: false, said: e },
    };
    let v = Stored { at: crate::audit::now(), ok: c.ok, said: c.said.clone() };
    if let Ok(b) = serde_json::to_vec(&v) {
        let _ = crate::queue::write_atomic(&paths.probe_file(), &b, 0o600);
    }
    Check { said: format!("{} (checked {})", c.said, v.at), ..c }
}

/// The last stored probe result, or "not checked yet".
pub fn last_probe(paths: &Paths) -> Check {
    let name = "outbound-25";
    match std::fs::read(paths.probe_file()).ok().and_then(|b| serde_json::from_slice::<Stored>(&b).ok()) {
        Some(v) => Check { name, ok: v.ok, said: format!("{} (checked {})", v.said, v.at) },
        None => Check { name, ok: false, said: "not checked yet — `aoex mail set delivery --mode direct` or `aoex mail test delivery --to <address> --probe-port-25 true` checks it".into() },
    }
}

/// Port 25 outbound: the probe domain's first exchanger greets us.
fn outbound(s: &Settings, r: &Resolver, t: Duration) -> Check {
    let name = "outbound-25";
    let hosts = match r.exchangers(&s.probe_domain) {
        Ok(Exchangers::Hosts(h)) => h,
        Ok(Exchangers::None(why)) => return Check { name, ok: false, said: format!("{}: {why} (mail.direct.probe-domain)", s.probe_domain) },
        Err(e) => return Check { name, ok: false, said: format!("{}: {e}", s.probe_domain) },
    };
    let mut last = String::from("no exchanger");
    for h in hosts.iter().take(2) {
        let addrs = r.addresses(h, s.mx_port);
        match crate::smtp_client::probe(&addrs, &s.helo, t) {
            Ok(_) => return Check { name, ok: true, said: format!("{h}:{} greets this node", s.mx_port) },
            Err(e) => last = format!("{h}:{}: {e}", s.mx_port),
        }
    }
    Check { name, ok: false, said: format!("no exchanger of {} answers on port {} — outbound port 25 is blocked? ({last})", s.probe_domain, s.mx_port) }
}

/// The reverse name of every address of the HELO name is the HELO name.
fn ptr(s: &Settings, r: &Resolver, ips: &[IpAddr]) -> Check {
    let name = "ptr";
    if ips.is_empty() {
        return Check { name, ok: false, said: format!("the HELO name {} has no address (mail.smtp.helo: the node's public name)", s.helo) };
    }
    let helo = s.helo.to_ascii_lowercase();
    let wrong: Vec<String> = ips
        .iter()
        .filter_map(|ip| match r.ptr(*ip) {
            Ok(n) if n.contains(&helo) => None,
            Ok(n) if n.is_empty() => Some(format!("{ip} has no reverse name")),
            Ok(n) => Some(format!("{ip} reverses to {}", n.join(", "))),
            Err(e) => Some(format!("{ip}: {e}")),
        })
        .collect();
    if wrong.is_empty() {
        Check { name, ok: true, said: format!("{} reverse to {helo}", ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")) }
    } else {
        Check { name, ok: false, said: format!("{} — the hoster sets the reverse name to {helo}", wrong.join("; ")) }
    }
}

/// The sender domain's SPF record names this node.
fn spf(s: &Settings, d: &Delivery, r: &Resolver, ips: &[IpAddr]) -> Check {
    let name = "spf";
    let domain = &d.dkim.domain;
    if domain.is_empty() {
        return Check { name, ok: false, said: "no sender domain (the DKIM domain: set delivery --dkim-domain)".into() };
    }
    let records: Vec<String> = r.txt(domain).unwrap_or_default().into_iter().filter(|t| t.to_ascii_lowercase().starts_with("v=spf1")).collect();
    let Some(rec) = records.first() else {
        return Check { name, ok: false, said: format!("{domain} publishes no SPF record — `aoex mail show dns --domain {domain}`") };
    };
    if spf_names(rec, &s.helo, ips) {
        Check { name, ok: true, said: format!("{domain}: {rec}") }
    } else {
        Check { name, ok: false, said: format!("{domain}: `{rec}` names neither a:{} nor the node's addresses ({})", s.helo, ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")) }
    }
}

/// Does an SPF record name `helo` (a:) or every one of `ips` (ip4:/ip6:)?
pub fn spf_names(rec: &str, helo: &str, ips: &[IpAddr]) -> bool {
    let terms: Vec<String> = rec.split_whitespace().map(|t| t.trim_start_matches('+').to_ascii_lowercase()).collect();
    if terms.iter().any(|t| *t == format!("a:{}", helo.to_ascii_lowercase())) {
        return true;
    }
    !ips.is_empty()
        && ips.iter().all(|ip| {
            let (k, full) = if ip.is_ipv4() { ("ip4", 32) } else { ("ip6", 128) };
            terms.iter().any(|t| *t == format!("{k}:{ip}") || *t == format!("{k}:{ip}/{full}"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_names_the_node() {
        let ips: Vec<IpAddr> = vec!["192.0.2.10".parse().unwrap()];
        assert!(spf_names("v=spf1 a:relay.example.net -all", "relay.example.net", &ips));
        assert!(spf_names("v=spf1 ip4:192.0.2.10 -all", "relay.example.net", &ips));
        assert!(spf_names("v=spf1 +ip4:192.0.2.10/32 include:_spf.mailersend.net -all", "x", &ips));
        assert!(!spf_names("v=spf1 include:_spf.mailersend.net -all", "relay.example.net", &ips));
        assert!(!spf_names("v=spf1 -all", "relay.example.net", &[]));
    }

    #[test]
    fn the_port_25_probe_runs_on_demand_and_is_remembered() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths { home: d.path().into(), data: d.path().into() };
        let c = last_probe(&p);
        assert!(!c.ok && c.said.starts_with("not checked yet"), "{c:?}");
        // a probe domain with no exchanger: probed, refused, stored with its time
        let dns = crate::dns::standin(|_, _| None);
        let s = Settings::load(&p, &move |k| match k {
            "AO_MAIL_DNS_RESOLVER" => Some(dns.to_string()),
            "AO_MAIL_DIRECT_PROBE_DOMAIN" => Some("nowhere.example".into()),
            _ => None,
        })
        .unwrap();
        let c = probe_port_25(&p, &s);
        assert!(!c.ok && c.said.contains("nowhere.example") && c.said.contains("(checked "), "{c:?}");
        let back = last_probe(&p);
        assert_eq!((back.ok, back.said), (false, c.said));
    }
}
