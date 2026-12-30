//! DMARC AGGREGATE REPORTS (RFC 7489 §7.2, appendix C) — what receivers say of the mail that names a sender domain:
//! how much passed, what was put aside or refused, and from which addresses.
//!
//! The relay receives no mail: the reports are files saved from the mailbox `mail.dns.dmarc-rua` names — the XML itself,
//! `.gz`, `.zip`, or the whole message (`.eml`) with one of them attached. They come from outside: what a file unpacks
//! to is bounded, one that does not read is named and leaves the others as they are, and one report that is there twice
//! (its receiver and its id) counts once.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use quick_xml::events::Event;
use serde::Serialize;

/// a file unpacks to at most this
const MOST: u64 = 64 << 20;

/// One line of a report: so many messages of one address, judged alike.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct Row {
    pub source: String,
    pub count: u64,
    /// `none`, `quarantine` or `reject`: what the receiver did
    pub disposition: String,
    /// DKIM or SPF passed for the domain of the From line
    pub dkim: bool,
    pub spf: bool,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct Report {
    pub receiver: String,
    pub id: String,
    pub domain: String,
    pub policy: String,
    /// seconds since 1970
    pub from: u64,
    pub to: u64,
    pub rows: Vec<Row>,
}

/// What all reports say of one domain.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct Domain {
    pub domain: String,
    /// the policy of the newest report
    pub policy: String,
    pub reports: usize,
    pub receivers: BTreeSet<String>,
    pub from: u64,
    pub to: u64,
    pub messages: u64,
    pub passed: u64,
    pub failed: u64,
    pub quarantined: u64,
    pub rejected: u64,
    /// per address with a message that failed: how many failed, most first
    pub failing: Vec<(String, u64)>,
}

/// A report from its XML.
pub fn parse(xml: &str) -> Result<Report, String> {
    let mut rd = quick_xml::Reader::from_str(xml);
    let (mut r, mut row) = (Report::default(), Row::default());
    let mut at: Vec<String> = Vec::new();
    let mut text = String::new();
    loop {
        match rd.read_event().map_err(|e| format!("no XML: {e}"))? {
            Event::Start(e) => {
                at.push(String::from_utf8_lossy(e.local_name().as_ref()).into_owned());
                text.clear();
                if at.ends_with(&["record".into()]) {
                    row = Row::default();
                }
            }
            Event::Text(t) => text.push_str(&t.unescape().map_err(|e| format!("no XML: {e}"))?),
            Event::CData(t) => text.push_str(&String::from_utf8_lossy(&t)),
            Event::End(_) => {
                let v = text.trim();
                let path = at.iter().map(String::as_str).collect::<Vec<_>>();
                let secs = |what: &str| v.parse::<u64>().map_err(|_| format!("{what}: {:?} is no time", short(v)));
                match path[..] {
                    ["feedback", "report_metadata", "org_name"] => r.receiver = short(v),
                    ["feedback", "report_metadata", "report_id"] => r.id = short(v),
                    ["feedback", "report_metadata", "date_range", "begin"] => r.from = secs("begin")?,
                    ["feedback", "report_metadata", "date_range", "end"] => r.to = secs("end")?,
                    ["feedback", "policy_published", "domain"] => r.domain = short(v).trim_end_matches('.').to_ascii_lowercase(),
                    ["feedback", "policy_published", "p"] => r.policy = short(v),
                    ["feedback", "record", "row", "source_ip"] => row.source = short(v),
                    ["feedback", "record", "row", "count"] => row.count = v.parse().map_err(|_| format!("count: {:?} is no number", short(v)))?,
                    ["feedback", "record", "row", "policy_evaluated", "disposition"] => row.disposition = short(v),
                    ["feedback", "record", "row", "policy_evaluated", "dkim"] => row.dkim = v == "pass",
                    ["feedback", "record", "row", "policy_evaluated", "spf"] => row.spf = v == "pass",
                    ["feedback", "record"] => r.rows.push(std::mem::take(&mut row)),
                    _ => {}
                }
                at.pop();
                text.clear();
            }
            Event::Eof if at.is_empty() => break,
            Event::Eof => return Err("it ends in the middle".into()),
            _ => {}
        }
    }
    if r.domain.is_empty() || r.id.is_empty() {
        return Err("no DMARC aggregate report: it names no domain or no report_id".into());
    }
    Ok(r)
}

/// what a stranger wrote, fit to be shown: one line, no control characters, not endless
fn short(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(200).collect()
}

fn unpacked(r: impl Read) -> Result<Vec<u8>, String> {
    let mut b = Vec::new();
    r.take(MOST + 1).read_to_end(&mut b).map_err(|e| e.to_string())?;
    if b.len() as u64 > MOST {
        return Err(format!("it unpacks to more than {} MiB", MOST >> 20));
    }
    Ok(b)
}

/// The reports in one file, whatever it is packed in.
pub fn read(bytes: &[u8]) -> Result<Vec<Report>, String> {
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return xml(&unpacked(flate2::read::MultiGzDecoder::new(bytes))?);
    }
    if bytes.starts_with(b"PK\x03\x04") {
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| format!("zip: {e}"))?;
        let (mut out, mut left) = (Vec::new(), MOST);
        for i in 0..z.len() {
            let f = z.by_index(i).map_err(|e| format!("zip: {e}"))?;
            if f.is_file() {
                let b = unpacked(f)?;
                left = left.checked_sub(b.len() as u64).ok_or_else(|| format!("it unpacks to more than {} MiB", MOST >> 20))?;
                out.extend(xml(&b)?);
            }
        }
        return Ok(out);
    }
    let start = bytes.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(0);
    if bytes[start..].starts_with(b"<") || bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return xml(bytes);
    }
    attached(&String::from_utf8_lossy(bytes))
}

fn xml(b: &[u8]) -> Result<Vec<Report>, String> {
    Ok(vec![parse(String::from_utf8_lossy(b).trim_start_matches('\u{feff}'))?])
}

/// The packed reports attached to a message: its base64 parts that are gzip or zip.
fn attached(mail: &str) -> Result<Vec<Report>, String> {
    let mail = mail.replace("\r\n", "\n");
    let (mut out, mut any) = (Vec::new(), false);
    // (each head ends at an empty line, a part's body at the next boundary, which begins with --)
    let mut rest = mail.as_str();
    while let Some((head, body)) = rest.split_once("\n\n") {
        rest = body;
        let part = head.rsplit("\n--").next().unwrap_or(head).to_ascii_lowercase();
        if !part.lines().any(|l| l.starts_with("content-transfer-encoding:") && l.contains("base64")) {
            continue;
        }
        let text: String = body.split("\n--").next().unwrap_or("").chars().filter(|c| !c.is_whitespace()).collect();
        let Ok(b) = base64::engine::general_purpose::STANDARD.decode(text) else { continue };
        if b.starts_with(&[0x1f, 0x8b]) || b.starts_with(b"PK\x03\x04") {
            any = true;
            out.extend(read(&b)?);
        }
    }
    if any {
        Ok(out)
    } else {
        Err("neither XML, gzip nor zip, and no such file is attached".into())
    }
}

/// Every report under `from` (a file, or a directory's files), and the files that did not read with their reason.
pub fn collect(from: &Path) -> Result<(Vec<Report>, Vec<(PathBuf, String)>), String> {
    let at = |e: std::io::Error| format!("{}: {e}", from.display());
    let mut files = Vec::new();
    if from.is_dir() {
        for e in std::fs::read_dir(from).map_err(at)? {
            let p = e.map_err(at)?.path();
            if p.is_file() {
                files.push(p);
            }
        }
        files.sort();
    } else {
        std::fs::metadata(from).map_err(at)?;
        files.push(from.to_path_buf());
    }
    let (mut all, mut bad, mut seen) = (Vec::new(), Vec::new(), BTreeSet::new());
    for f in files {
        let r = std::fs::File::open(&f).map_err(|e| e.to_string()).and_then(unpacked).and_then(|b| read(&b));
        match r {
            Ok(rs) => all.extend(rs.into_iter().filter(|r| seen.insert((r.receiver.clone(), r.id.clone(), r.domain.clone())))),
            Err(e) => bad.push((f, e)),
        }
    }
    Ok((all, bad))
}

/// The reports per domain; `only`: of this one.
pub fn domains(all: &[Report], only: &str) -> Vec<Domain> {
    let only = only.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut out: BTreeMap<&str, (Domain, BTreeMap<&str, u64>)> = BTreeMap::new();
    for r in all.iter().filter(|r| only.is_empty() || r.domain == only) {
        let (d, bad) = out.entry(&r.domain).or_insert_with(|| (Domain { domain: r.domain.clone(), from: r.from, ..Default::default() }, BTreeMap::new()));
        d.reports += 1;
        d.receivers.insert(r.receiver.clone());
        d.from = d.from.min(r.from);
        if r.to >= d.to {
            (d.to, d.policy) = (r.to, r.policy.clone());
        }
        for row in &r.rows {
            d.messages = d.messages.saturating_add(row.count);
            match row.disposition.as_str() {
                "quarantine" => d.quarantined = d.quarantined.saturating_add(row.count),
                "reject" => d.rejected = d.rejected.saturating_add(row.count),
                _ => {}
            }
            if row.dkim || row.spf {
                d.passed = d.passed.saturating_add(row.count);
            } else {
                d.failed = d.failed.saturating_add(row.count);
                let n = bad.entry(&row.source).or_default();
                *n = n.saturating_add(row.count);
            }
        }
    }
    out.into_values()
        .map(|(mut d, bad)| {
            d.failing = bad.into_iter().map(|(a, n)| (a.to_string(), n)).collect();
            d.failing.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            d
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn report(id: &str, end: u64) -> String {
        format!(
            r#"<?xml version="1.0"?>
<feedback>
 <report_metadata><org_name>receiver &amp; co</org_name><email>x@receiver.example</email><report_id>{id}</report_id><date_range><begin>1000</begin><end>{end}</end></date_range></report_metadata>
 <policy_published><domain>Shop.example</domain><adkim>r</adkim><p>quarantine</p><sp>none</sp><pct>100</pct></policy_published>
 <record><row><source_ip>192.0.2.1</source_ip><count>40</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>shop.example</header_from></identifiers><auth_results><dkim><domain>shop.example</domain><result>pass</result></dkim></auth_results></record>
 <record><row><source_ip>198.51.100.7</source_ip><count>3</count><policy_evaluated><disposition>quarantine</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row><identifiers><header_from>shop.example</header_from></identifiers><auth_results><spf><domain>other.example</domain><result>pass</result></spf></auth_results></record>
</feedback>"#
        )
    }

    fn gz(s: &str) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(s.as_bytes()).unwrap();
        e.finish().unwrap()
    }

    fn zipped(s: &str) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        z.start_file("r.xml", zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(s.as_bytes()).unwrap();
        z.finish().unwrap().into_inner()
    }

    #[test]
    fn a_report_reads_from_whatever_it_is_packed_in() {
        let x = report("1", 2000);
        let r = parse(&x).unwrap();
        assert_eq!((r.receiver.as_str(), r.domain.as_str(), r.policy.as_str(), r.from, r.to, r.rows.len()), ("receiver & co", "shop.example", "quarantine", 1000, 2000, 2));
        // (a result under auth_results is not the domain's own: another domain's SPF passed there)
        assert!(r.rows[0].dkim && !r.rows[0].spf && !r.rows[1].spf);
        let b64 = base64::engine::general_purpose::STANDARD.encode(gz(&x));
        let lines = b64.as_bytes().chunks(76).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\r\n");
        let mail = format!("From: r@receiver.example\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b\r\nContent-Type: application/gzip\r\nContent-Transfer-Encoding: base64\r\n\r\n{lines}\r\n--b--\r\n");
        for packed in [x.clone().into_bytes(), gz(&x), zipped(&x), mail.into_bytes()] {
            assert_eq!(read(&packed).unwrap(), [r.clone()]);
        }
    }

    #[test]
    fn what_is_no_report_is_refused() {
        for bad in ["", "hello\n\nworld", "<feedback>", "<html></html>", "<feedback><report_metadata><report_id>1</report_id></report_metadata></feedback>"] {
            assert!(read(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(parse(&report("1", 2000).replace("<count>3<", "<count>-3<")).unwrap_err().contains("no number"));
        // a small file that unpacks without end
        let bomb = gz(&" ".repeat(MOST as usize + 10));
        assert!(bomb.len() < 1 << 20 && read(&bomb).unwrap_err().contains("more than 64 MiB"));
    }

    #[test]
    fn a_report_counts_once_and_a_broken_file_hides_no_other() {
        let d = tempfile::tempdir().unwrap();
        for (n, b) in [("a.xml", report("1", 2000).into_bytes()), ("a-again.xml.gz", gz(&report("1", 2000))), ("b.zip", zipped(&report("2", 3000))), ("notes.txt", b"nothing".to_vec())] {
            std::fs::write(d.path().join(n), b).unwrap();
        }
        let (all, bad) = collect(d.path()).unwrap();
        assert_eq!((all.len(), bad.len()), (2, 1));
        assert!(bad[0].0.ends_with("notes.txt"));
        let s = domains(&all, "SHOP.example.");
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].reports, s[0].messages, s[0].passed, s[0].failed, s[0].quarantined, s[0].rejected, s[0].from, s[0].to), (2, 86, 80, 6, 6, 0, 1000, 3000));
        assert_eq!(s[0].failing, [("198.51.100.7".to_string(), 6)]);
        assert!(domains(&all, "other.example").is_empty());
        assert!(collect(&d.path().join("none")).is_err());
    }
}
