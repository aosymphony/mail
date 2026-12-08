//! THE PREREQUISITES OF DIRECT DELIVERY — what `aoex mail show status` checks
//! before direct mode is a good idea (until they hold, the provider is the
//! way): the node reaches other exchangers on port 25 (a connect, the
//! greeting, QUIT — no mail), the HELO name's addresses have it as their
//! reverse name (PTR), and the sender domain's SPF record names the node
//! (`a:<helo>` or its addresses).

use std::net::IpAddr;
use std::time::Duration;

use serde::Serialize;

use crate::config::{Delivery, Settings};
use crate::dns::{Exchangers, Resolver};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub said: String,
}

/// Every prerequisite, checked now.
pub fn direct(settings: &Settings, d: &Delivery) -> Vec<Check> {
    let t = Duration::from_secs(settings.timeout_secs.min(5));
    let r = match Resolver::new(&settings.resolver, t) {
        Ok(r) => r,
        Err(e) => return vec![Check { name: "resolver", ok: false, said: e }],
    };
    let ips = r.ips(&settings.helo);
    vec![outbound(settings, &r, t), ptr(settings, &r, &ips), spf(settings, d, &r, &ips)]
}

/// Port 25 outbound: the probe domain's first exchanger greets us.
fn outbound(s: &Settings, r: &Resolver, t: Duration) -> Check {
    let name = "outbound-25";
    let hosts = match r.exchangers(&s.probe_domain) {
        Ok(Exchangers::Hosts(h)) => h,
        Ok(Exchangers::None(why)) => return Check { name, ok: false, said: format!("{}: {why} (mail.probe-domain)", s.probe_domain) },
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
        return Check { name, ok: false, said: format!("the HELO name {} has no address (mail.helo: the node's public name)", s.helo) };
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
}
