//! DELIVERY STATUS NOTIFICATIONS to the envelope sender (RFC 3461, the
//! report RFC 3464): a `multipart/report; report-type=delivery-status` from
//! the null sender — a human part, the `message/delivery-status` part (per
//! recipient: Final-Recipient, Original-Recipient from ORCPT, Action,
//! Status, Diagnostic-Code) and the returned headers (`text/rfc822-headers`)
//! or, with RET=FULL, the message (`message/rfc822`).
//!
//! When: `failed` for a recipient refused for good or expired (NOTIFY
//! FAILURE, the default); `delayed` once, after `mail.dsn.delay-after`
//! (NOTIFY DELAY, the default); `relayed` on NOTIFY SUCCESS when the next
//! hop does not offer DSN (one that does takes the duty on). NOTIFY NEVER:
//! none. Never for a message from the null sender. The operators' notice
//! (`mail.bounce.to`) is a separate copy.

use crate::queue::{Queued, Rcpt};

/// The status code (`5.1.1`) in a server's answer, else the class's default.
pub fn status_of(reply: &str, action: &str) -> String {
    let found = reply.split_whitespace().find(|w| {
        let p: Vec<&str> = w.split('.').collect();
        p.len() == 3 && ["2", "4", "5"].contains(&p[0]) && p[1..].iter().all(|x| !x.is_empty() && x.len() <= 3 && x.chars().all(|c| c.is_ascii_digit()))
    });
    match (found, action) {
        (Some(s), _) => s.to_string(),
        (None, "failed") => "5.0.0".into(),
        (None, "delayed") => "4.0.0".into(),
        _ => "2.0.0".into(),
    }
}

/// The notice for `rcpts` of `q` (`action` failed | delayed | relayed);
/// `original` the queued message.
pub fn report(q: &Queued, rcpts: &[&Rcpt], action: &str, helo: &str, original: &[u8]) -> Vec<u8> {
    let b = format!("dsn-{}", crate::queue::new_id());
    let date = crate::smtp_server::rfc5322_date();
    let (subject, human) = match action {
        "failed" => ("Undelivered Mail Returned to Sender", "could not be delivered to the recipient(s) below; the relay gave up"),
        "delayed" => ("Delayed Mail (still being retried)", "has not been delivered yet to the recipient(s) below; the relay keeps trying until it expires"),
        _ => ("Delivery Status Notification (Relayed)", "was relayed to the recipient(s) below; the next server sends no further notice"),
    };
    let arrival = time::OffsetDateTime::from_unix_timestamp(q.received as i64).ok().and_then(|t| t.format(&time::format_description::well_known::Rfc2822).ok()).unwrap_or_default();
    let mut st = format!("Reporting-MTA: dns; {helo}\r\n");
    if !q.envelope.envid.is_empty() {
        st.push_str(&format!("Original-Envelope-Id: {}\r\n", q.envelope.envid));
    }
    st.push_str(&format!("Arrival-Date: {arrival}\r\n"));
    let mut list = String::new();
    for r in rcpts {
        list.push_str(&format!("  {}{}\r\n", r.addr, if r.error.is_empty() { String::new() } else { format!(" — {}", r.error) }));
        st.push_str(&format!("\r\nFinal-Recipient: rfc822; {}\r\n", r.addr));
        if !r.orcpt.is_empty() {
            st.push_str(&format!("Original-Recipient: {}\r\n", r.orcpt.replacen(';', "; ", 1)));
        }
        st.push_str(&format!("Action: {action}\r\nStatus: {}\r\n", status_of(&r.error, action)));
        if !r.error.is_empty() {
            st.push_str(&format!("Diagnostic-Code: smtp; {}\r\n", r.error));
        }
    }
    let orig = crate::dkim::crlf(original);
    let (returned, rtype) = if q.envelope.ret == "full" {
        (orig.clone(), "message/rfc822")
    } else {
        let end = orig.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 2).unwrap_or(orig.len());
        (orig[..end].to_vec(), "text/rfc822-headers")
    };
    let mut out = format!(
        "From: Mail Delivery System <mailer-daemon@{helo}>\r\nTo: <{to}>\r\nSubject: {subject}\r\nDate: {date}\r\nMessage-ID: <{id}@{helo}>\r\nAuto-Submitted: auto-replied\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=\"{b}\"\r\n\r\n--{b}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nYour message {qid} (sent {arrival}) {human}:\r\n\r\n{list}\r\n--{b}\r\nContent-Type: message/delivery-status\r\n\r\n{st}\r\n--{b}\r\nContent-Type: {rtype}\r\n\r\n",
        to = q.from,
        id = crate::queue::new_id(),
        qid = q.id,
    )
    .into_bytes();
    out.extend_from_slice(&returned);
    if !returned.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_report_names_each_recipient_and_returns_the_headers() {
        let d = tempfile::tempdir().unwrap();
        let s = crate::queue::Store { queue: d.path().join("q"), failed: d.path().join("f") };
        let mut r1 = Rcpt::new("ops@example.net");
        r1.orcpt = "rfc822;Ops@Example.net".into();
        r1.error = "550 5.1.1 …@example.net: no such user".into();
        let env = crate::queue::Envelope { envid: "QQ314159".into(), ..Default::default() };
        let q = s.enqueue_with("noreply@example.org", vec![r1], b"From: a@example.org\r\nSubject: hi\r\n\r\nthe body\r\n", "127.0.0.1", env).unwrap();
        let m = String::from_utf8(report(&q, &[&q.rcpts[0]], "failed", "relay.example.org", b"From: a@example.org\r\nSubject: hi\r\n\r\nthe body\r\n")).unwrap();
        assert!(m.contains("To: <noreply@example.org>") && m.contains("report-type=delivery-status"), "{m}");
        assert!(m.contains("Original-Envelope-Id: QQ314159") && m.contains("Final-Recipient: rfc822; ops@example.net") && m.contains("Original-Recipient: rfc822; Ops@Example.net"), "{m}");
        assert!(m.contains("Action: failed\r\nStatus: 5.1.1\r\n") && m.contains("text/rfc822-headers") && m.contains("Subject: hi") && !m.contains("the body"), "{m}");
        assert_eq!(status_of("421 try later", "delayed"), "4.0.0");
        assert_eq!(status_of("", "relayed"), "2.0.0");
    }
}
