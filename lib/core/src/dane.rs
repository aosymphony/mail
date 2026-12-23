//! DANE FOR SMTP (RFC 7672): an exchanger whose MX answer and TLSA records
//! the resolver says are DNSSEC-validated (the AD bit of `mail.dns.resolver`
//! — the node's own validating resolver) is spoken to with STARTTLS, and its
//! certificate must match one of its usable TLSA records, or nothing is sent:
//!
//! - DANE-EE (usage 3): the end-entity certificate (selector 0) or its
//!   public key (selector 1) matches — names and dates are not checked
//!   (RFC 7672 §3.1.1);
//! - DANE-TA (usage 2): a certificate of the presented chain matches, and
//!   the chain verifies to it as the trust anchor for the exchanger's name;
//! - PKIX-TA/PKIX-EE (usages 0, 1) are unusable for SMTP (§3.1.3): a
//!   TLSA set of those only is no DANE.
//!
//! Matching types: 0 the data itself, 1 SHA-256, 2 SHA-512. DANE takes
//! precedence over MTA-STS (RFC 8461 §2).

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

/// One usable TLSA record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlsa {
    pub usage: u8,
    pub selector: u8,
    pub mtype: u8,
    pub data: Vec<u8>,
}

/// The usable records (DANE-TA, DANE-EE; known selector and matching type).
pub fn usable(records: &[crate::dns::Rdata]) -> Vec<Tlsa> {
    records
        .iter()
        .filter_map(|r| match r {
            crate::dns::Rdata::Tlsa(u, s, m, d) if (*u == 2 || *u == 3) && *s <= 1 && *m <= 2 => Some(Tlsa { usage: *u, selector: *s, mtype: *m, data: d.clone() }),
            _ => None,
        })
        .collect()
}

/// Reads one DER element at `pos`: (tag, the content's start, the element's end).
fn der(b: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *b.get(pos)?;
    let l0 = *b.get(pos + 1)? as usize;
    let (len, start) = if l0 < 0x80 {
        (l0, pos + 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(pos + 2 + i)? as usize;
        }
        (len, pos + 2 + n)
    };
    let end = start.checked_add(len)?;
    (end <= b.len()).then_some((tag, start, end))
}

/// The SubjectPublicKeyInfo (DER) of an X.509 certificate.
pub fn spki_of(cert: &[u8]) -> Option<Vec<u8>> {
    let (_, c, _) = der(cert, 0)?; // Certificate SEQUENCE
    let (_, t, _) = der(cert, c)?; // TBSCertificate SEQUENCE
    let mut p = t;
    let (tag, _, e) = der(cert, p)?;
    if tag == 0xa0 {
        p = e; // [0] version
    }
    // serial, signature, issuer, validity, subject
    for _ in 0..5 {
        p = der(cert, p)?.2;
    }
    let (tag, _, e) = der(cert, p)?;
    (tag == 0x30).then(|| cert[p..e].to_vec())
}

/// Does `cert` match `t`?
pub fn matches(t: &Tlsa, cert: &[u8]) -> bool {
    let data = match t.selector {
        0 => cert.to_vec(),
        _ => match spki_of(cert) {
            Some(s) => s,
            None => return false,
        },
    };
    let h = match t.mtype {
        0 => data,
        1 => aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &data).as_ref().to_vec(),
        _ => aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA512, &data).as_ref().to_vec(),
    };
    h == t.data
}

/// The certificate check of a DANE session.
#[derive(Debug)]
pub struct Verifier {
    pub records: Vec<Tlsa>,
    pub provider: Arc<rustls::crypto::CryptoProvider>,
}

impl Verifier {
    pub fn new(records: Vec<Tlsa>) -> Verifier {
        Verifier { records, provider: fndn_tls::provider() }
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(&self, ee: &CertificateDer<'_>, chain: &[CertificateDer<'_>], name: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        for t in self.records.iter().filter(|t| t.usage == 3) {
            if matches(t, ee.as_ref()) {
                return Ok(ServerCertVerified::assertion());
            }
        }
        for t in self.records.iter().filter(|t| t.usage == 2) {
            for ta in chain.iter().filter(|c| matches(t, c.as_ref())) {
                let mut roots = rustls::RootCertStore::empty();
                if roots.add(ta.clone().into_owned()).is_err() {
                    continue;
                }
                let Ok(v) = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone()).build() else { continue };
                if v.verify_server_cert(ee, chain, name, ocsp, now).is_ok() {
                    return Ok(ServerCertVerified::assertion());
                }
            }
        }
        Err(rustls::Error::General("DANE: the certificate matches none of the exchanger's TLSA records".into()))
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The DER certificates of a PEM file's text.
pub fn pem_certs(text: &str) -> Vec<Vec<u8>> {
    use base64::Engine as _;
    text.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .filter_map(|b| {
            let b64: String = b.split("-----END CERTIFICATE-----").next().unwrap_or("").split_whitespace().collect();
            base64::engine::general_purpose::STANDARD.decode(b64).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Rdata;

    #[test]
    fn usable_records_and_the_public_key_of_a_certificate() {
        let pki = fndn_tls::testkit::TestPki::new(fndn_tls::testkit::CertKind::EcdsaP256).unwrap();
        let leaf = pem_certs(&std::fs::read_to_string(&pki.cert_pem).unwrap()).remove(0);
        let ca = pem_certs(&std::fs::read_to_string(&pki.ca_pem).unwrap()).remove(0);
        let spki = spki_of(&leaf).unwrap();
        assert_eq!(spki[0], 0x30);
        assert!(spki.len() > 60 && spki.len() < 120, "{}", spki.len());
        let sha = |d: &[u8]| aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, d).as_ref().to_vec();
        let ee = Tlsa { usage: 3, selector: 1, mtype: 1, data: sha(&spki) };
        assert!(matches(&ee, &leaf) && !matches(&ee, &ca));
        assert!(matches(&Tlsa { usage: 3, selector: 0, mtype: 0, data: leaf.clone() }, &leaf));
        let rec = [Rdata::Tlsa(1, 1, 1, vec![0; 32]), Rdata::Tlsa(3, 1, 1, sha(&spki)), Rdata::Tlsa(3, 2, 1, vec![])];
        assert_eq!(usable(&rec), vec![ee.clone()]);
        // DANE-EE: names and the issuer do not matter
        let v = Verifier::new(vec![ee]);
        let name = ServerName::try_from("mx.elsewhere.example").unwrap();
        assert!(v.verify_server_cert(&CertificateDer::from(leaf.clone()), &[], &name, &[], UnixTime::now()).is_ok());
        let v = Verifier::new(vec![Tlsa { usage: 3, selector: 1, mtype: 1, data: vec![1; 32] }]);
        assert!(v.verify_server_cert(&CertificateDer::from(leaf.clone()), &[], &name, &[], UnixTime::now()).is_err());
        // DANE-TA: the CA in the chain matches, the chain verifies to it for the exchanger's name
        let ta = Verifier::new(vec![Tlsa { usage: 2, selector: 0, mtype: 1, data: sha(&ca) }]);
        let local = ServerName::try_from("localhost").unwrap();
        assert!(ta.verify_server_cert(&CertificateDer::from(leaf.clone()), &[CertificateDer::from(ca.clone())], &local, &[], UnixTime::now()).is_ok());
        assert!(ta.verify_server_cert(&CertificateDer::from(leaf.clone()), &[CertificateDer::from(ca)], &name, &[], UnixTime::now()).is_err(), "DANE-TA checks the name");
        assert!(ta.verify_server_cert(&CertificateDer::from(leaf), &[], &local, &[], UnixTime::now()).is_err(), "no TA in the chain");
    }
}
