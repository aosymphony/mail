//! INTERNATIONALISED DOMAIN NAMES for SMTPUTF8 (RFC 6531): a domain given
//! in Unicode (`bücher.example`) becomes its ASCII form (`xn--bcher-kva.example`,
//! Punycode RFC 3492 per label) before the MX lookup and on the wire to a
//! server that does not offer SMTPUTF8; the ASCII form is what the queue
//! keeps. The mapping is the lower case of each character (no further
//! IDNA2008 table): a name that needs more is refused by the exchanger.

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

fn adapt(mut delta: u32, points: u32, first: bool) -> u32 {
    delta /= if first { DAMP } else { 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
}

fn digit(d: u32) -> char {
    (if d < 26 { b'a' + d as u8 } else { b'0' + (d - 26) as u8 }) as char
}

/// One label in Punycode (without the `xn--` prefix).
pub fn punycode(label: &str) -> Result<String, String> {
    let input: Vec<u32> = label.chars().map(|c| c as u32).collect();
    let mut out: String = label.chars().filter(|c| c.is_ascii()).collect();
    let b = out.len() as u32;
    let mut h = b;
    if b > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias) = (INITIAL_N, 0u32, INITIAL_BIAS);
    let overflow = || format!("{label}: too long for Punycode");
    while (h as usize) < input.len() {
        let m = input.iter().copied().filter(|&c| c >= n).min().ok_or_else(overflow)?;
        delta = delta.checked_add((m - n).checked_mul(h + 1).ok_or_else(overflow)?).ok_or_else(overflow)?;
        n = m;
        for &c in &input {
            if c < n {
                delta = delta.checked_add(1).ok_or_else(overflow)?;
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, h + 1, h == b);
                delta = 0;
                h += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    Ok(out)
}

/// A domain in its ASCII form: each label with a non-ASCII character
/// lower-cased and written `xn--<punycode>`; an ASCII label lower-cased.
pub fn to_ascii(domain: &str) -> Result<String, String> {
    let d = domain.trim().trim_end_matches('.');
    let mut labels = Vec::new();
    for l in d.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}']) {
        if l.is_ascii() {
            labels.push(l.to_ascii_lowercase());
        } else {
            let low: String = l.chars().flat_map(char::to_lowercase).collect();
            if low.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(format!("{domain}: not a host name"));
            }
            labels.push(format!("xn--{}", punycode(&low)?));
        }
    }
    Ok(labels.join("."))
}

/// Does `s` need SMTPUTF8 (any byte above ASCII)?
pub fn is_utf8(s: &str) -> bool {
    !s.is_ascii()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rfc_3492_samples_and_mail_domains() {
        assert_eq!(punycode("bücher").unwrap(), "bcher-kva");
        assert_eq!(punycode("münchen").unwrap(), "mnchen-3ya");
        // RFC 3492 §7.1 (L) Japanese "3年B組金八先生"
        assert_eq!(punycode("3年b組金八先生").unwrap(), "3b-ww4c5e180e575a65lsy2b");
        // (A) Arabic (Egyptian)
        assert_eq!(punycode("\u{0644}\u{064A}\u{0647}\u{0645}\u{0627}\u{0628}\u{062A}\u{0643}\u{0644}\u{0645}\u{0648}\u{0634}\u{0639}\u{0631}\u{0628}\u{064A}\u{061F}").unwrap(), "egbpdaj6bu4bxfgehfvwxn");
        assert_eq!(to_ascii("Bücher.Example.").unwrap(), "xn--bcher-kva.example");
        assert_eq!(to_ascii("example.org").unwrap(), "example.org");
        assert_eq!(to_ascii("пример.испытание").unwrap(), "xn--e1afmkfd.xn--80akhbyknj4f");
        assert!(is_utf8("José") && !is_utf8("jose"));
    }
}
