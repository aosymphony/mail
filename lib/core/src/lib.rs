//! `mail-core` — AO'S LOCAL MAIL RELAY (family mail).
//!
//! The one submission point every AO sender hands its outgoing mail to —
//! Keycloak's invites, the notifier's mail channel, the families — and the
//! way the mail leaves the estate: straight to the recipients' mail
//! exchangers (direct: MX, STARTTLS, DKIM, a rate per domain) or through a
//! mail provider (a smarthost: MailerSend, any SMTP). Outbound only: there
//! are no mailboxes.
//!
//! - [`smtp_server`] — the submission listener (loopback and the AO node
//!   network only; no open relay).
//! - [`queue`] — the on-disk queue: a message survives a restart; backoff,
//!   expiry, failed messages kept.
//! - [`deliver`] — an attempt and the worker; [`smtp_client`] the client;
//!   [`dns`] the MX lookup; [`dkim`] the signature.
//! - [`config`] — the paths, the settings, the delivery file.
//! - [`records`] — the DNS records a sender domain needs.
//! - [`audit`] — the hash-chained audit and the structured log: domains and
//!   counts, never an address's local part, a subject, a body or a link.
//! - [`health`] — the health contract; [`serve`] the daemon; [`metrics`]
//!   the delivery metrics (Prometheus text on the health listener).
//! - [`dmarc`] — the aggregate reports receivers send, read from files.
//! - [`mtasts`], [`dane`], [`tlsrpt`] — MTA-STS, DANE and TLS reporting of
//!   direct delivery; [`dsn`] the delivery status notifications; [`idn`]
//!   the ASCII form of a Unicode domain (SMTPUTF8).

pub mod addr;
pub mod audit;
pub mod config;
pub mod dane;
pub mod deliver;
pub mod dkim;
pub mod dmarc;
pub mod dns;
pub mod dsn;
pub mod health;
pub mod idn;
pub mod keystore;
pub mod metrics;
pub mod mtasts;
pub mod prereq;
pub mod queue;
pub mod records;
pub mod serve;
#[cfg(feature = "testkit")]
pub mod sink;
pub mod smtp_client;
pub mod smtp_server;
pub mod tlsrpt;
