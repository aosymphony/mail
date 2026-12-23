//! MAIL ADDRESSES as the relay takes them: `local@domain` (an envelope
//! address, RFC 5321 path without the source route), the domain lower-cased
//! and checked as a host name, and how an address is SHOWN where a person's
//! address must not appear — the audit, the log, a status line: its domain
//! only (`…@example.org`).

/// An envelope address: the local part as given, the domain lower-case.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Addr {
    pub local: String,
    pub domain: String,
}

impl Addr {
    /// Parses `local@domain`, `<local@domain>` or `Name <local@domain>`.
    pub fn parse(s: &str) -> Result<Addr, String> {
        let s = bare(s);
        let (local, domain) = s.rsplit_once('@').ok_or_else(|| "an address is local@domain".to_string())?;
        if local.is_empty() || local.len() > 64 {
            return Err("the local part of an address is 1 to 64 characters".into());
        }
        if local.chars().any(|c| c.is_whitespace() || c.is_control() || c == '<' || c == '>' || c == ',') {
            return Err("the local part of an address holds no blank, comma or angle bracket".into());
        }
        let domain = crate::idn::to_ascii(domain)?;
        check_domain(&domain)?;
        Ok(Addr { local: local.to_string(), domain })
    }

    /// Does the address need SMTPUTF8 on the wire (a UTF-8 local part; the
    /// domain is kept in its ASCII form)?
    pub fn needs_utf8(&self) -> bool {
        crate::idn::is_utf8(&self.local)
    }

    /// The address as an SMTP path writes it.
    pub fn full(&self) -> String {
        format!("{}@{}", self.local, self.domain)
    }

    /// The address as the audit and the log show it: its domain only.
    pub fn shown(&self) -> String {
        format!("…@{}", self.domain)
    }
}

impl std::fmt::Display for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.local, self.domain)
    }
}

/// `Name <addr>`, `<addr>` or `addr` → `addr`.
pub fn bare(s: &str) -> &str {
    let s = s.trim();
    match (s.find('<'), s.rfind('>')) {
        (Some(a), Some(b)) if a < b => s[a + 1..b].trim(),
        _ => s,
    }
}

/// A host name: labels of letters, digits and hyphens, at least two, each
/// 1–63 characters, 253 in all.
pub fn check_domain(d: &str) -> Result<(), String> {
    if d.is_empty() || d.len() > 253 {
        return Err("a domain is 1 to 253 characters".into());
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 && d != "localhost" {
        return Err(format!("{d}: a mail domain has at least two labels"));
    }
    for l in labels {
        if l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-') || !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(format!("{d}: not a host name"));
        }
    }
    Ok(())
}

/// A text with every mail address in it replaced by its domain-only form
/// and every link by `<link>` — what a remote server's answer may carry
/// before it goes into the audit or the log.
pub fn redact(text: &str) -> String {
    let mut out = Vec::new();
    for word in text.split(' ') {
        let low = word.to_ascii_lowercase();
        if low.contains("://") || low.starts_with("www.") {
            out.push("<link>".to_string());
            continue;
        }
        match word.find('@') {
            Some(at) if at > 0 && at + 1 < word.len() => {
                let start = word[..at].rfind(['<', '(', '"', '\'', ':', '=']).map(|i| i + 1).unwrap_or(0);
                let rest = &word[at + 1..];
                let end = rest.find(['>', ')', '"', '\'', ',', ';']).unwrap_or(rest.len());
                out.push(format!("{}…@{}{}", &word[..start], &rest[..end], &rest[end..]));
            }
            _ => out.push(word.to_string()),
        }
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_parse_with_their_domain_lower_case() {
        let a = Addr::parse("Ops <Ops.Team@Example.ORG.>").unwrap();
        assert_eq!((a.local.as_str(), a.domain.as_str()), ("Ops.Team", "example.org"));
        assert_eq!(a.shown(), "…@example.org");
        assert!(Addr::parse("nobody").is_err());
        assert!(Addr::parse("a b@example.org").is_err());
        assert!(Addr::parse("x@-bad.example").is_err());
        assert!(Addr::parse("x@single").is_err());
        assert!(Addr::parse("root@localhost").is_ok());
        // SMTPUTF8: a Unicode domain is kept in its ASCII form, a UTF-8 local part as given
        let u = Addr::parse("José@Bücher.example").unwrap();
        assert_eq!((u.local.as_str(), u.domain.as_str(), u.needs_utf8()), ("José", "xn--bcher-kva.example", true));
        assert!(!Addr::parse("jose@bücher.example").unwrap().needs_utf8());
    }

    #[test]
    fn redaction_leaves_no_local_part_and_no_link() {
        let r = redact("550 5.1.1 <bob.smith@example.org>: Recipient address rejected, see https://help.example/x?t=abc");
        assert!(!r.contains("bob.smith") && !r.contains("https") && !r.contains("t=abc"), "{r}");
        assert!(r.contains("<…@example.org>:"), "{r}");
        assert_eq!(redact("421 try later"), "421 try later");
    }
}
