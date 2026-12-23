//! THE DNS RECORDS A SENDER DOMAIN NEEDS for the relay's delivery, and
//! whether the domain publishes them:
//!
//! - DKIM `<selector>._domainkey.<domain>` TXT `v=DKIM1; k=rsa; p=…` — the
//!   relay's key (direct delivery, or any mode with a signer set);
//! - SPF `<domain>` TXT — direct: `v=spf1 a:<the relay's HELO name> -all`;
//!   provider: the provider's mechanism (MailerSend
//!   `include:_spf.mailersend.net`);
//! - DMARC `_dmarc.<domain>` TXT `v=DMARC1; p=<mail.dns.dmarc-policy>; adkim=r; aspf=r`
//!   (quarantine by default)
//!   — only when the domain has none (an existing policy is kept);
//!   with `rua=mailto:<mail.dns.dmarc-rua>` when that setting names the
//!   mailbox the aggregate reports go to;
//! - Ed25519 DKIM `<ed25519 selector>._domainkey.<domain>` TXT
//!   `v=DKIM1; k=ed25519; p=…` when the delivery signs with Ed25519 too;
//! - a key being rotated out (`aoex mail rotate key`): its record stays
//!   (`dkim-old`) until the overlap is over, then it is to be removed
//!   (`dkim-retired`: state `retire` while published — `apply dns` removes
//!   it through dnsm);
//! - TLS-RPT `_smtp._tls.<domain>` TXT `v=TLSRPTv1; rua=mailto:<mail.dns.tlsrpt-rua>`
//!   (by hand while no mailbox is named);
//! - what dnsm cannot write: the provider's own DKIM records (its
//!   dashboard), the reverse name (PTR) of the node's public address.
//!
//! A record is `present` (the domain publishes this value), `missing` or
//! `differs` (an SPF or DMARC record with another value: one per name, so
//! it is replaced by hand, never added beside).

use serde::Serialize;

use crate::config::{profile, Delivery, Mode, Settings};
use crate::dns::Resolver;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Needed {
    /// dkim | spf | dmarc | provider-dkim | ptr
    pub kind: String,
    /// The full name (no final dot).
    pub name: String,
    pub rtype: String,
    /// The value to publish; empty = it comes from elsewhere (`why`).
    pub value: String,
    /// dnsm can write it.
    pub writable: bool,
    pub why: String,
    /// present | missing | differs | unknown (the resolver did not answer)
    pub state: String,
    /// What the domain publishes now under the name (SPF/DMARC/DKIM only).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub published: Vec<String>,
}

/// The records `domain` needs for `delivery`; `dkim_record` is the relay
/// key's TXT value when the signer is set for this domain.
pub fn needed(domain: &str, d: &Delivery, s: &Settings, dkim_record: Option<String>) -> Vec<Needed> {
    needed_with(domain, d, s, dkim_record, &[])
}

/// A further DKIM record of the domain: (kind, selector, value, why) —
/// dkim-ed25519, dkim-old, dkim-retired.
pub type DkimExtra = (String, String, String, String);

/// [`needed`] with the Ed25519 and rotation records.
pub fn needed_with(domain: &str, d: &Delivery, s: &Settings, dkim_record: Option<String>, extra: &[DkimExtra]) -> Vec<Needed> {
    let mut out = Vec::new();
    let mk = |kind: &str, name: String, value: String, writable: bool, why: &str| Needed {
        kind: kind.into(),
        name,
        rtype: "TXT".into(),
        value,
        writable,
        why: why.into(),
        state: "unknown".into(),
        published: Vec::new(),
    };
    if let Some(v) = dkim_record.filter(|_| d.dkim.domain == domain) {
        out.push(mk("dkim", format!("{}._domainkey.{domain}", d.dkim.selector), v, true, "the public half of the relay's DKIM key: receivers check the signature against it"));
    }
    if d.dkim.domain == domain {
        for (kind, sel, value, why) in extra {
            out.push(mk(kind, format!("{sel}._domainkey.{domain}"), value.clone(), true, why));
        }
    }
    match d.mode {
        Mode::Direct => {
            let helo = &s.helo;
            let spf = if helo.contains('.') { format!("v=spf1 a:{helo} -all") } else { "v=spf1 a -all".to_string() };
            out.push(mk("spf", domain.to_string(), spf, true, "the hosts that send for the domain: the relay's node by its HELO name (mail.smtp.helo)"));
        }
        Mode::Provider => {
            let p = d.provider.clone().unwrap_or_default();
            match profile(&p.name) {
                Some((_, _, _, mech)) => out.push(mk("spf", domain.to_string(), format!("v=spf1 {mech} -all"), true, "the provider's servers send for the domain")),
                None => out.push(mk("spf", domain.to_string(), String::new(), false, "the provider names its SPF mechanism (its documentation): `v=spf1 include:<provider's> -all`")),
            }
            out.push(Needed {
                kind: "provider-dkim".into(),
                name: domain.to_string(),
                rtype: "TXT/CNAME".into(),
                value: String::new(),
                writable: false,
                why: "the provider's DKIM record(s) and return path: copied from its dashboard (the runbook mail-relay.md), written with `aoex dnsm create record`".into(),
                state: "unknown".into(),
                published: Vec::new(),
            });
        }
    }
    let rua = if s.dmarc_rua.is_empty() { String::new() } else { format!("; rua=mailto:{}", s.dmarc_rua) };
    out.push(mk(
        "dmarc",
        format!("_dmarc.{domain}"),
        format!("v=DMARC1; p={}; adkim=r; aspf=r{rua}", s.dmarc_policy),
        true,
        "what receivers do with mail that fails SPF and DKIM; an existing policy is kept",
    ));
    if s.tlsrpt_rua.is_empty() {
        out.push(mk("tlsrpt", format!("_smtp._tls.{domain}"), String::new(), false, "TLS reports about mail to the domain go to a mailbox: name it with mail.dns.tlsrpt-rua (the relay receives no mail)"));
    } else {
        out.push(mk("tlsrpt", format!("_smtp._tls.{domain}"), format!("v=TLSRPTv1; rua=mailto:{}", s.tlsrpt_rua), true, "where senders report the TLS of their sessions to the domain's exchangers (RFC 8460)"));
    }
    if d.mode == Mode::Direct {
        out.push(Needed {
            kind: "ptr".into(),
            name: format!("the node's public address → {}", s.helo),
            rtype: "PTR".into(),
            value: s.helo.clone(),
            writable: false,
            why: "receivers check that the sending address names the HELO host; set by the address's owner (the hoster)".into(),
            state: "unknown".into(),
            published: Vec::new(),
        });
    }
    out
}

/// Fills each record's state from what the domain publishes.
pub fn check(records: &mut [Needed], r: &Resolver) {
    for n in records.iter_mut().filter(|n| n.rtype == "TXT" && !n.value.is_empty() || n.kind == "spf") {
        let Ok(txt) = r.txt(&n.name) else { continue };
        let prefix = match n.kind.as_str() {
            "spf" => "v=spf1",
            "dmarc" => "v=DMARC1",
            "tlsrpt" => "v=TLSRPTv1",
            _ => "v=DKIM1",
        };
        let norm = |s: &str| s.split(';').map(|p| p.trim()).filter(|p| !p.is_empty()).collect::<Vec<_>>().join("; ");
        let same: Vec<String> = txt.into_iter().filter(|t| t.trim_start().to_ascii_lowercase().starts_with(&prefix.to_ascii_lowercase())).collect();
        n.state = if !n.value.is_empty() && same.iter().any(|t| norm(t) == norm(&n.value)) {
            "present"
        } else if same.is_empty() {
            "missing"
        } else if n.kind == "dmarc" {
            // a DMARC policy the domain has is kept
            "present"
        } else {
            "differs"
        }
        .into();
        if n.kind == "dkim-retired" {
            n.state = if n.state == "present" { "retire".into() } else { "gone".into() };
        }
        n.published = same;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{standin, Rdata, T_TXT};

    fn settings() -> Settings {
        let d = tempfile::tempdir().unwrap();
        let p = crate::config::Paths { home: d.path().into(), data: d.path().into() };
        Settings::load(&p, &|k| (k == "AO_MAIL_SMTP_HELO").then(|| "ao01.example.org".into())).unwrap()
    }

    #[test]
    fn direct_with_a_signer_and_what_the_domain_publishes() {
        let mut d = Delivery { mode: crate::config::Mode::Direct, ..Delivery::default() };
        d.dkim.domain = "example.org".into();
        d.dkim.selector = "ao1".into();
        let mut n = needed("example.org", &d, &settings(), Some("v=DKIM1; k=rsa; p=AAAA".into()));
        assert_eq!(n.iter().map(|x| x.kind.as_str()).collect::<Vec<_>>(), vec!["dkim", "spf", "dmarc", "tlsrpt", "ptr"]);
        assert_eq!(n[0].name, "ao1._domainkey.example.org");
        assert_eq!(n[1].value, "v=spf1 a:ao01.example.org -all");
        let addr = standin(|name, t| match (name, t) {
            ("ao1._domainkey.example.org", T_TXT) => Some(vec![Rdata::Txt("v=DKIM1;k=rsa; p=AAAA".into())]),
            ("example.org", T_TXT) => Some(vec![Rdata::Txt("v=spf1 -all".into()), Rdata::Txt("google-site-verification=x".into())]),
            ("_dmarc.example.org", T_TXT) => Some(vec![Rdata::Txt("v=DMARC1; p=reject".into())]),
            _ => None,
        });
        check(&mut n, &Resolver::new(&[addr.to_string()], std::time::Duration::from_secs(2)).unwrap());
        assert_eq!(n.iter().map(|x| x.state.as_str()).collect::<Vec<_>>(), vec!["present", "differs", "present", "unknown", "unknown"]);
        assert_eq!(n[1].published, vec!["v=spf1 -all"]);
    }

    #[test]
    fn provider_mode_names_the_providers_spf_and_its_own_dkim() {
        let d = Delivery {
            mode: Mode::Provider,
            provider: Some(crate::config::Smarthost { name: "mailersend".into(), host: "smtp.mailersend.net".into(), port: 587, starttls: true, ..Default::default() }),
            ..Default::default()
        };
        let n = needed("example.org", &d, &settings(), None);
        assert_eq!(n[0].value, "v=spf1 include:_spf.mailersend.net -all");
        assert!(n.iter().any(|x| x.kind == "provider-dkim" && !x.writable));
        assert!(!n.iter().any(|x| x.kind == "ptr"));
    }

    #[test]
    fn ed25519_rotation_tlsrpt_and_dmarc_rua_records() {
        let mut d = Delivery { mode: crate::config::Mode::Direct, ..Delivery::default() };
        d.dkim.domain = "example.org".into();
        d.dkim.selector = "ao2".into();
        let dir = tempfile::tempdir().unwrap();
        let p = crate::config::Paths { home: dir.path().into(), data: dir.path().into() };
        let s = Settings::load(&p, &|k| match k {
            "AO_MAIL_DNS_DMARC_RUA" => Some("mailto:dmarc@example.org".into()),
            "AO_MAIL_DNS_TLSRPT_RUA" => Some("tls@example.org".into()),
            _ => None,
        })
        .unwrap();
        let extra = vec![("dkim-ed25519".to_string(), "ed1".to_string(), "v=DKIM1; k=ed25519; p=AA".to_string(), "x".to_string()), ("dkim-retired".to_string(), "ao1".to_string(), "v=DKIM1; k=rsa; p=OLD".to_string(), "x".to_string())];
        let mut n = needed_with("example.org", &d, &s, Some("v=DKIM1; k=rsa; p=NEW".into()), &extra);
        let kinds: Vec<&str> = n.iter().map(|x| x.kind.as_str()).collect();
        assert_eq!(kinds, vec!["dkim", "dkim-ed25519", "dkim-retired", "spf", "dmarc", "tlsrpt", "ptr"]);
        assert!(n[4].value.ends_with("; rua=mailto:dmarc@example.org"), "{}", n[4].value);
        assert_eq!(n[5].value, "v=TLSRPTv1; rua=mailto:tls@example.org");
        let addr = standin(|name, t| match (name, t) {
            ("ao1._domainkey.example.org", T_TXT) => Some(vec![Rdata::Txt("v=DKIM1; k=rsa; p=OLD".into())]),
            _ => None,
        });
        check(&mut n, &Resolver::new(&[addr.to_string()], std::time::Duration::from_secs(2)).unwrap());
        assert_eq!(n[2].state, "retire");
        assert_eq!(n[1].state, "missing");
        let none = needed("example.org", &d, &settings(), None);
        assert!(none.iter().any(|x| x.kind == "tlsrpt" && !x.writable));
    }

    #[test]
    fn the_dmarc_policy_is_a_setting() {
        let d = tempfile::tempdir().unwrap();
        let p = crate::config::Paths { home: d.path().into(), data: d.path().into() };
        let s = Settings::load(&p, &|k| (k == "AO_MAIL_DNS_DMARC_POLICY").then(|| "reject".into())).unwrap();
        let n = needed("example.org", &Delivery::default(), &s, None);
        assert!(n.iter().any(|x| x.kind == "dmarc" && x.value.starts_with("v=DMARC1; p=reject;")), "{n:?}");
    }
}
