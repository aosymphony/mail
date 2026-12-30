//! `aoex mail` — AO'S LOCAL MAIL RELAY (family mail): the one submission
//! point every AO sender hands its mail to, and how the mail leaves the
//! estate — straight to the recipients' exchangers or through a provider.
//!
//! - `set delivery` — direct (MX, STARTTLS, DKIM, a rate per domain) or
//!   provider (a smarthost: MailerSend, any SMTP; the password a safe://
//!   reference); `show delivery`; `test delivery --to` — a test mail now.
//! - `show queue`, `rerun message`, `delete message` — what waits, again now,
//!   away.
//! - `show dns` — the DKIM, SPF and DMARC records a sender domain needs and
//!   whether it publishes them; `apply dns` — the missing ones written
//!   through dnsm (a dry run unless --dry-run false).
//! - `set route`, `delete route`, `create smarthost`, `delete smarthost`,
//!   `show routes` — a recipient domain's own way, further smarthosts in
//!   order (failover), the order the relay tries.
//! - `rotate key` — a new DKIM key under a new selector (RSA or Ed25519),
//!   the old one kept until the overlap is over.
//! - `show status` — the relay daemon, its health, its queue; `show
//!   metrics` — the delivery metrics the daemon serves.
//! - `serve` — the daemon (the unit ao-mail).
//!
//! Exit: 0 · 1 the test mail or a record not delivered/written · 2 usage ·
//! 3 refused (the configuration, a reference, a message not there).

mod ops;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

/// The family's message catalog (MAIL<NNNN><severity>).
pub(crate) const MESSAGES: &str = include_str!("../../specs/msgs/messages.yaml");

/// AO's local mail relay: the one submission point every AO sender (Keycloak's
/// invites, the notifier, the families) hands its outgoing mail to, and how it
/// leaves the estate — straight to the recipients' mail exchangers (MX,
/// STARTTLS, DKIM, a queue with retries) or through a mail provider's
/// smarthost (MailerSend, any SMTP). Outbound only: no mailboxes
#[derive(Parser)]
#[command(name = "aoex-mail", bin_name = "aoex mail", version, disable_help_subcommand = true)]
pub(crate) struct Cli {
    #[command(subcommand)]
    command: Top,
}

#[derive(Subcommand)]
enum Top {
    /// Set: delivery — how the relay delivers: direct or through a provider.
    Set {
        #[command(subcommand)]
        cmd: SetCmd,
    },
    /// Show: delivery, queue, dns, dmarc-reports, status — the delivery, what waits, the records a sender domain needs, what receivers report of it, the daemon.
    Show {
        #[command(subcommand)]
        cmd: ShowCmd,
    },
    /// Test: delivery — a test mail through the delivery now, its outcome said.
    Test {
        #[command(subcommand)]
        cmd: TestCmd,
    },
    /// Rerun: message — a waiting or failed message tried again now.
    Rerun {
        #[command(subcommand)]
        cmd: RerunCmd,
    },
    /// Delete: message — a message taken out of the queue (a dry run unless --dry-run false).
    Delete {
        #[command(subcommand)]
        cmd: DeleteCmd,
    },
    /// Apply: dns — the records a sender domain lacks, written through dnsm (a dry run unless --dry-run false).
    Apply {
        #[command(subcommand)]
        cmd: ApplyCmd,
    },
    /// Create: smarthost — a further smarthost after the provider (failover, in order).
    Create {
        #[command(subcommand)]
        cmd: CreateCmd,
    },
    /// Rotate: key — a new DKIM key under a new selector, the old one kept until the overlap is over.
    Rotate {
        #[command(subcommand)]
        cmd: RotateCmd,
    },
    /// Run the relay: the submission listener, the delivery worker, the health answers (the unit ao-mail).
    ///
    /// Listens where `mail.submit.listen` says (127.0.0.1:2525), takes mail from
    /// the clients `mail.submit.allow` names only (the node, the AO node network),
    /// queues it under $AO_DATA/mail/queue and delivers it by the delivery
    /// file; the health contract on `mail.health.listen` (127.0.0.1:7474).
    /// Runs until stopped. Exit 3 when it cannot start (an address taken,
    /// the delivery file broken, the data directory not writable).
    #[command(after_long_help = "Examples:\n  aoex mail serve\n  AO_MAIL_SUBMIT_LISTEN=127.0.0.1:2600 aoex mail serve")]
    Serve,
    /// Write the man pages (`aoex-mail.1`, `aoex-mail-<verb>.1`).
    #[command(hide = true)]
    GenMan {
        #[arg(long, default_value = "cli/man")]
        out: PathBuf,
    },
    /// Dump the CLI surface spec (`specs/run/cli/cli.yaml`).
    #[command(hide = true, name = "gen-specs-cli")]
    GenSpecsCli {
        #[arg(long, default_value = "specs/run/cli/cli.yaml")]
        out: PathBuf,
    },
}

/// The format of what a command writes on stdout.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub(crate) enum Output {
    Text,
    Json,
    Yaml,
}

/// How the relay delivers.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub(crate) enum ModeArg {
    Direct,
    Provider,
}

/// The TLS rule of direct delivery.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub(crate) enum TlsArg {
    /// The setting mail.direct.tls (opportunistic by default), read at each delivery.
    Setting,
    Opportunistic,
    Required,
}

/// The messages `show queue` lists.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub(crate) enum StateArg {
    All,
    Queued,
    Deferred,
    Failed,
}

fn dry_run_help() -> &'static str {
    "true (the default) = say what would change, change nothing; false = make the change"
}

#[derive(Subcommand)]
enum SetCmd {
    /// How the relay delivers: direct (to the recipients' exchangers) or provider (a smarthost) — the delivery file, as a whole.
    ///
    /// No delivery set = provider mode without a smarthost: nothing leaves.
    /// direct (the alternative to a provider): the exchangers by the MX
    /// lookup, STARTTLS opportunistic (or required), a rate per recipient
    /// domain, DKIM-signed when --dkim-domain and --dkim-selector name a
    /// signer — the key is generated and kept in safe
    /// (safe://bao/kv/ao/mail/dkim/<domain>/<selector>#private_key), in a
    /// 0600 file under $AO_DATA/mail/dkim only while safe is unavailable
    /// (MAIL1014W), or --dkim-key-ref names one; --mode direct probes
    /// outbound port 25 (connect, EHLO, QUIT to an exchanger of
    /// mail.direct.probe-domain — never a message; the result kept for show
    /// status) and warns about missing prerequisites (outbound 25, PTR,
    /// SPF: MAIL1015W).
    /// provider: --provider mailersend fills host, port and STARTTLS; any
    /// other SMTP server by --host/--port; the login --smtp-user and its
    /// password --password-ref safe://… only (resolved at send time, never
    /// stored, printed or logged). The running relay reads the file at its
    /// next delivery. Audited. Exit 0; 3 refused (a password that is no
    /// safe:// reference, a provider without a host).
    #[command(
        after_long_help = "Examples:\n  aoex mail set delivery --mode direct --dkim-domain aomation.net --dkim-selector ao1\n  aoex mail set delivery --mode provider --provider mailersend --smtp-user MS_abc@aomation.net --password-ref safe://bao/kv/ao/mail/mailersend#password\n  aoex mail set delivery --mode provider --provider smtp --host smtp.example.org --port 587 --dry-run true"
    )]
    Delivery {
        /// direct = to the recipients' exchangers; provider = through a smarthost.
        #[arg(long, value_enum, value_name = "MODE", required = true)]
        mode: ModeArg,
        /// The provider's profile: mailersend (its host, port 587, STARTTLS) or smtp (any SMTP server: --host); empty = smtp. Provider mode only.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        /// The smarthost's host name; empty = the profile's (mailersend). Provider mode only.
        #[arg(long, value_name = "HOST", default_value = "")]
        host: String,
        /// The smarthost's port; 0 = the profile's, else 587 (465 with --ssl true).
        #[arg(long, value_name = "PORT", default_value_t = 0)]
        port: u16,
        /// true = STARTTLS after connecting (the certificate verified).
        #[arg(long, value_name = "STARTTLS", default_value_t = true, action = clap::ArgAction::Set)]
        starttls: bool,
        /// true = TLS from the first byte (port 465); not with --starttls true.
        #[arg(long, value_name = "SSL", default_value_t = false, action = clap::ArgAction::Set)]
        ssl: bool,
        /// The smarthost's login; empty = it asks none.
        #[arg(long = "smtp-user", value_name = "SMTP_USER", default_value = "")]
        smtp_user: String,
        /// The login's password BY REFERENCE: safe://<store>/<path>#<key> (resolved at send time, never shown); empty = none.
        #[arg(long = "password-ref", value_name = "PASSWORD_REF", default_value = "")]
        password_ref: String,
        /// Direct mode's TLS: opportunistic (STARTTLS when offered), required (a verified certificate, else no delivery), or setting (the default) = the setting mail.direct.tls, opportunistic by default.
        #[arg(long, value_enum, value_name = "TLS", default_value = "setting")]
        tls: TlsArg,
        /// Direct mode: messages per minute to one recipient domain (the rest wait); 0 (the default) = the setting mail.direct.rate-per-domain, 30 by default.
        #[arg(long = "rate-per-domain", value_name = "RATE_PER_DOMAIN", default_value_t = 0)]
        rate_per_domain: u32,
        /// The DKIM signing domain (d=); empty = no signature.
        #[arg(long = "dkim-domain", value_name = "DKIM_DOMAIN", default_value = "")]
        dkim_domain: String,
        /// The DKIM selector (s=): the key's record is <selector>._domainkey.<domain>; empty = the setting mail.dkim.selector (ao1 by default) when --dkim-domain is given.
        #[arg(long = "dkim-selector", value_name = "DKIM_SELECTOR", default_value = "")]
        dkim_selector: String,
        /// The DKIM private key by reference (PKCS#8 PEM); empty = the key the relay generates and keeps in safe (a file under $AO_DATA/mail/dkim while safe is unavailable).
        #[arg(long = "dkim-key-ref", value_name = "DKIM_KEY_REF", default_value = "")]
        dkim_key_ref: String,
        /// A second DKIM signature by an Ed25519 key (RFC 8463) under this selector; empty = RSA only. The key is generated and kept in safe like the RSA one, or --dkim-ed25519-key-ref names one.
        #[arg(long = "dkim-ed25519-selector", value_name = "DKIM_ED25519_SELECTOR", default_value = "")]
        dkim_ed25519_selector: String,
        /// The Ed25519 private key by reference (PKCS#8 PEM); empty = generated.
        #[arg(long = "dkim-ed25519-key-ref", value_name = "DKIM_ED25519_KEY_REF", default_value = "")]
        dkim_ed25519_key_ref: String,
        /// Provider mode: messages per minute through the smarthost (its own limit; the rest wait); 0 (the default) = no limit.
        #[arg(long = "rate-per-minute", value_name = "RATE_PER_MINUTE", default_value_t = 0)]
        rate_per_minute: u32,
        /// Provider mode: true = when every smarthost failed for now, deliver directly to the recipients' exchangers instead of waiting; false (the default) = wait.
        #[arg(long = "fallback-direct", value_name = "FALLBACK_DIRECT", default_value_t = false, action = clap::ArgAction::Set)]
        fallback_direct: bool,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = false, help = "true = say what would be set (and where the DKIM key would be kept), change nothing; false (the default) = set it")]
        dry_run: bool,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// A recipient domain's own way: direct, or through a smarthost of its own (or the delivery's smarthosts) — whatever the delivery's mode.
    ///
    /// --domain example.org takes that domain; .example.org every domain
    /// below it (an exact route wins). A route replaces the domain's route
    /// of before; the routes, further smarthosts and DKIM rotations are kept
    /// by `set delivery`. The running relay reads it at its next delivery.
    /// Audited. Exit 0; 3 refused (a password that is no safe:// reference,
    /// provider mode without a smarthost).
    #[command(
        after_long_help = "Examples:\n  aoex mail set route --domain example.org --mode direct\n  aoex mail set route --domain .example.com --mode provider --provider smtp --host smtp.example.net --port 587\n  aoex mail set route --domain example.org --mode direct --dry-run true"
    )]
    Route {
        /// The recipient domain (example.org), or .example.org for every domain below it.
        #[arg(long, value_name = "DOMAIN", required = true)]
        domain: String,
        /// direct = to the domain's exchangers; provider = a smarthost (--host, or the delivery's smarthosts when none is named).
        #[arg(long, value_enum, value_name = "MODE", required = true)]
        mode: ModeArg,
        /// The route's smarthost profile: mailersend or smtp (--host); empty = the delivery's smarthosts (provider mode).
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        /// The route's smarthost; empty = the profile's, or the delivery's smarthosts.
        #[arg(long, value_name = "HOST", default_value = "")]
        host: String,
        /// The smarthost's port; 0 = the profile's, else 587 (465 with --ssl true).
        #[arg(long, value_name = "PORT", default_value_t = 0)]
        port: u16,
        /// true = STARTTLS after connecting (the certificate verified).
        #[arg(long, value_name = "STARTTLS", default_value_t = true, action = clap::ArgAction::Set)]
        starttls: bool,
        /// true = TLS from the first byte (port 465); not with --starttls true.
        #[arg(long, value_name = "SSL", default_value_t = false, action = clap::ArgAction::Set)]
        ssl: bool,
        /// The smarthost's login; empty = it asks none.
        #[arg(long = "smtp-user", value_name = "SMTP_USER", default_value = "")]
        smtp_user: String,
        /// The login's password BY REFERENCE: safe://<store>/<path>#<key>; empty = none.
        #[arg(long = "password-ref", value_name = "PASSWORD_REF", default_value = "")]
        password_ref: String,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = false, help = "true = say what the route would be, change nothing; false (the default) = set it")]
        dry_run: bool,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

#[derive(Subcommand)]
enum CreateCmd {
    /// A further smarthost, tried after the provider and the ones before it when they do not answer or answer 4xx for the whole message (failover).
    ///
    /// Appended at the end of the order (`show routes`). Its password is a
    /// safe:// reference only, resolved at send time. Audited. Exit 0; 3
    /// refused (no host, a password that is no reference, the same host
    /// and port twice).
    #[command(after_long_help = "Examples:\n  aoex mail create smarthost --host smtp2.example.net --port 587 --smtp-user relay --password-ref safe://bao/kv/ao/mail/smtp2#password\n  aoex mail create smarthost --provider mailersend --smtp-user MS_x@aomation.net --password-ref safe://bao/kv/ao/mail/ms2#password --dry-run true")]
    Smarthost {
        /// The profile: mailersend (its host, port 587, STARTTLS) or smtp (any SMTP server: --host); empty = smtp.
        #[arg(long, value_name = "PROVIDER", default_value = "")]
        provider: String,
        /// The smarthost's host name; empty = the profile's.
        #[arg(long, value_name = "HOST", default_value = "")]
        host: String,
        /// The smarthost's port; 0 = the profile's, else 587 (465 with --ssl true).
        #[arg(long, value_name = "PORT", default_value_t = 0)]
        port: u16,
        /// true = STARTTLS after connecting (the certificate verified).
        #[arg(long, value_name = "STARTTLS", default_value_t = true, action = clap::ArgAction::Set)]
        starttls: bool,
        /// true = TLS from the first byte (port 465); not with --starttls true.
        #[arg(long, value_name = "SSL", default_value_t = false, action = clap::ArgAction::Set)]
        ssl: bool,
        /// The smarthost's login; empty = it asks none.
        #[arg(long = "smtp-user", value_name = "SMTP_USER", default_value = "")]
        smtp_user: String,
        /// The login's password BY REFERENCE: safe://<store>/<path>#<key>; empty = none.
        #[arg(long = "password-ref", value_name = "PASSWORD_REF", default_value = "")]
        password_ref: String,
        /// Messages per minute through it (its own limit); 0 (the default) = no limit.
        #[arg(long = "rate-per-minute", value_name = "RATE_PER_MINUTE", default_value_t = 0)]
        rate_per_minute: u32,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = false, help = "true = say where it would go in the order, change nothing; false (the default) = add it")]
        dry_run: bool,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

/// The algorithm of a DKIM key.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub(crate) enum AlgorithmArg {
    Rsa,
    Ed25519,
}

#[derive(Subcommand)]
enum RotateCmd {
    /// A new DKIM key for the sender domain under a new selector: its record to publish now, the switch to it after --switch-after hours, the old record removed after --overlap hours more.
    ///
    /// The new key is generated and kept in safe (as `set delivery` does).
    /// Until the switch the old key signs, so the new record has time to
    /// spread; after it the new one signs and the old record stays for the
    /// overlap, so mail it signed still verifies; then `show dns` says
    /// `retire` and `apply dns` removes it through dnsm. --algorithm
    /// ed25519 with no Ed25519 key yet adds one (a second signature, no
    /// switch to wait for). Audited. Exit 0; 3 refused (no DKIM signer for
    /// the domain, the selector in use).
    #[command(after_long_help = "Examples:\n  aoex mail rotate key --domain aomation.net --selector ao2\n  aoex mail rotate key --domain aomation.net --algorithm ed25519 --selector ed1\n  aoex mail rotate key --domain aomation.net --selector ao3 --switch-after 72 --overlap 336 --dry-run true")]
    Key {
        /// The signing domain (the delivery's --dkim-domain).
        #[arg(long, value_name = "DOMAIN", required = true)]
        domain: String,
        /// rsa (the default) or ed25519.
        #[arg(long, value_enum, value_name = "ALGORITHM", default_value = "rsa")]
        algorithm: AlgorithmArg,
        /// The new selector (letters, digits, hyphens, dots).
        #[arg(long, value_name = "SELECTOR", required = true)]
        selector: String,
        /// Hours until the new key signs (its record spreads meanwhile).
        #[arg(long = "switch-after", value_name = "SWITCH_AFTER", default_value_t = 48)]
        switch_after: u64,
        /// Hours the old record stays after the switch.
        #[arg(long, value_name = "OVERLAP", default_value_t = 168)]
        overlap: u64,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = false, help = "true = say what the rotation would do, change nothing; false (the default) = rotate")]
        dry_run: bool,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

#[derive(Subcommand)]
enum ShowCmd {
    /// The delivery: the mode, the smarthost (its password's reference, never a value), direct mode's TLS and rate, the DKIM signer.
    ///
    /// Read only; no secret read. Exit 0; 3 the delivery file does not hold.
    #[command(after_long_help = "Examples:\n  aoex mail show delivery\n  aoex mail show delivery --output json")]
    Delivery {
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// The messages in the queue: id, state, age, attempts, the next attempt, the recipients' domains, the last answer.
    ///
    /// Read only. Recipients are shown by their domain (…@example.org),
    /// never by their address. Exit 0.
    #[command(after_long_help = "Examples:\n  aoex mail show queue\n  aoex mail show queue --state failed --output json")]
    Queue {
        /// all, queued (not tried yet), deferred (waiting for the next attempt), failed (refused or expired).
        #[arg(long, value_enum, value_name = "STATE", default_value = "all")]
        state: StateArg,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// The DNS records a sender domain needs for the delivery — DKIM, SPF, DMARC (and what dnsm cannot write) — and whether the domain publishes them.
    ///
    /// Asks the resolver for each record: present, missing, differs (an SPF
    /// record with another value). Read only; `aoex mail apply dns` writes
    /// the missing ones through dnsm. Exit 0; 3 the domain is no domain.
    #[command(after_long_help = "Examples:\n  aoex mail show dns --domain aomation.net\n  aoex mail show dns --domain aomation.net --output json")]
    Dns {
        /// The sender domain (aomation.net).
        #[arg(long, value_name = "DOMAIN", required = true)]
        domain: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// What receivers report of the mail that names a sender domain (DMARC aggregate reports): messages, passed, failed, put aside, refused, and the addresses whose mail failed.
    ///
    /// The relay receives no mail: save the reports from the mailbox the
    /// DMARC record names (mail.dns.dmarc-rua) into a directory — XML, .gz,
    /// .zip or whole messages (.eml). Read only. An address that fails is a
    /// sender of yours without SPF and DKIM, or somebody else using your
    /// name; look at it before the policy becomes stricter. One report there
    /// twice counts once; a file that does not read is named. Exit 0; 3
    /// nothing there reads as a report.
    #[command(after_long_help = "Examples:\n  aoex mail show dmarc-reports --from /srv/dmarc\n  aoex mail show dmarc-reports --from /srv/dmarc --domain example.org --output json")]
    DmarcReports {
        /// The directory with the reports, or one file.
        #[arg(long, value_name = "PATH", required = true)]
        from: PathBuf,
        /// Only this sender domain; empty = all.
        #[arg(long, value_name = "DOMAIN", default_value = "")]
        domain: String,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// The relay: is the daemon running (its health answer), where it listens, the delivery mode, the queue's numbers, the last delivery, where the DKIM key is, and which prerequisites of direct delivery are missing.
    ///
    /// Read only. The direct prerequisites: outbound-25 (the last stored
    /// result of the port-25 probe with its time, or "not checked yet" — the
    /// probe runs only at set delivery --mode direct and at test delivery
    /// --probe-port-25 true, never here), ptr (mail.smtp.helo's addresses reverse to it), spf
    /// (the sender domain's SPF names the node). The DKIM key: in safe, or
    /// a fallback file (safe was unavailable). Exit 0 when the relay
    /// answers ready; 1 when it does not (the rest is still shown).
    #[command(after_long_help = "Examples:\n  aoex mail show status\n  aoex mail show status --output json")]
    Status {
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// The order the relay tries: the provider and the further smarthosts (failover), direct delivery after them or not, and the routes per recipient domain.
    ///
    /// Read only; passwords by reference only. Exit 0; 3 the delivery file
    /// does not hold.
    #[command(after_long_help = "Examples:\n  aoex mail show routes\n  aoex mail show routes --output json")]
    Routes {
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
    /// The delivery metrics the running relay serves on its health listener (`/metrics`, the Prometheus text obsv and moni scrape).
    ///
    /// Queue depth by state, the oldest waiting message, messages taken,
    /// outcomes per recipient domain and way, TLS results by policy,
    /// throttling. Read only. Exit 0; 1 the relay does not answer
    /// (mail.health.listen off or the daemon down).
    #[command(after_long_help = "Examples:\n  aoex mail show metrics")]
    Metrics,
}

#[derive(Subcommand)]
enum TestCmd {
    /// A test mail through the delivery now: queued, delivered at once, the outcome said (delivered, deferred with the reason, failed).
    ///
    /// The mail says it is AO's test. It goes through the same path as
    /// every message (DKIM, TLS, the provider's login); --via relay submits
    /// it to the running relay's listener as every sender does, and waits
    /// for the relay's outcome. A deferred one stays in the queue for the
    /// relay (`delete message` takes it out). Audited by domain. Exit 0
    /// delivered; 1 deferred, failed, or no outcome in time; 3 refused (the
    /// address, the relay not taking it).
    #[command(
        after_long_help = "Examples:\n  aoex mail test delivery --to ops@aomation.de\n  aoex mail test delivery --to ops@aomation.de --from noreply@aomation.net\n  aoex mail test delivery --to ops@aomation.de --via relay --wait-for 60\n  aoex mail test delivery --to ops@aomation.de --probe-port-25 true"
    )]
    Delivery {
        /// The address the test mail goes to.
        #[arg(long, value_name = "TO", required = true)]
        to: String,
        /// The sender; empty = noreply@ the DKIM domain, else noreply@ the relay's HELO name.
        #[arg(long = "from", value_name = "FROM", default_value = "")]
        from: String,
        /// now = this command delivers it at once (the relay's delivery path, no daemon needed); relay = it is submitted to the running relay's listener like any sender's mail and the relay's outcome waited for.
        #[arg(long, value_enum, value_name = "VIA", default_value = "now")]
        via: ViaArg,
        /// --via relay: seconds to wait for the relay's outcome.
        #[arg(long = "wait-for", value_name = "WAIT_FOR", default_value_t = 30)]
        wait_for: u64,
        /// true = first probe outbound port 25 (an exchanger of mail.direct.probe-domain: connect, EHLO, QUIT — never a message) and store the result for `show status`; false (the default) = no probe.
        #[arg(long = "probe-port-25", value_name = "PROBE_PORT_25", default_value_t = false, action = clap::ArgAction::Set)]
        probe_port_25: bool,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

/// How a test mail goes.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq, Debug)]
pub(crate) enum ViaArg {
    Now,
    Relay,
}

#[derive(Subcommand)]
enum RerunCmd {
    /// A deferred or failed message tried again now (a failed one back in the queue, its expiry counted from now).
    ///
    /// The running relay tries it within its next pass (30 s, at once when
    /// woken by a new message). Audited. Exit 0; 3 no such message.
    #[command(after_long_help = "Examples:\n  aoex mail rerun message --id 20261208140000-1a2b3c4d")]
    Message {
        /// The message's id (`show queue`).
        #[arg(long, value_name = "ID", required = true)]
        id: String,
    },
}

#[derive(Subcommand)]
enum DeleteCmd {
    /// A message taken out of the queue for good, its body with it (a dry run unless --dry-run false).
    ///
    /// Audited. Exit 0; 3 no such message.
    #[command(after_long_help = "Examples:\n  aoex mail delete message --id 20261208140000-1a2b3c4d\n  aoex mail delete message --id 20261208140000-1a2b3c4d --dry-run false")]
    Message {
        /// The message's id (`show queue`).
        #[arg(long, value_name = "ID", required = true)]
        id: String,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = true, help = dry_run_help())]
        dry_run: bool,
    },
    /// A recipient domain's route taken away: its mail goes the delivery's way again (a dry run unless --dry-run false).
    ///
    /// Audited. Exit 0; 3 no such route.
    #[command(after_long_help = "Examples:\n  aoex mail delete route --domain example.org\n  aoex mail delete route --domain example.org --dry-run false")]
    Route {
        /// The route's domain as `show routes` lists it.
        #[arg(long, value_name = "DOMAIN", required = true)]
        domain: String,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = true, help = dry_run_help())]
        dry_run: bool,
    },
    /// A further smarthost taken out of the order (a dry run unless --dry-run false); the provider itself is `set delivery`'s.
    ///
    /// Audited. Exit 0; 3 no such further smarthost.
    #[command(after_long_help = "Examples:\n  aoex mail delete smarthost --host smtp2.example.net\n  aoex mail delete smarthost --host smtp2.example.net --port 587 --dry-run false")]
    Smarthost {
        /// The smarthost's host name.
        #[arg(long, value_name = "HOST", required = true)]
        host: String,
        /// Its port; 0 = any port of that host.
        #[arg(long, value_name = "PORT", default_value_t = 0)]
        port: u16,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = true, help = dry_run_help())]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum ApplyCmd {
    /// The records a sender domain lacks (show dns: missing, writable) written through dnsm — `aoex dnsm create record` per record, a dry run unless --dry-run false.
    ///
    /// A record that differs (an SPF record with another value) is not
    /// written beside it: replace it through dnsm by hand. dnsm's own rules
    /// hold (its provider, four eyes for a production zone:
    /// --changes-approval). Exit 0; 1 a record dnsm did not write; 3 refused.
    #[command(after_long_help = "Examples:\n  aoex mail apply dns --domain aomation.net\n  aoex mail apply dns --domain aomation.net --dry-run false")]
    Dns {
        /// The sender domain (aomation.net).
        #[arg(long, value_name = "DOMAIN", required = true)]
        domain: String,
        /// The dnsm zone the records go into; empty = the domain.
        #[arg(long, value_name = "ZONE", default_value = "")]
        zone: String,
        /// The id of the approval another account granted for a production zone's change (dnsm's four eyes); empty = none.
        #[arg(long = "changes-approval", value_name = "CHANGES_APPROVAL", default_value = "")]
        approval: String,
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = true, help = dry_run_help())]
        dry_run: bool,
        /// text for a person, json for a program, yaml.
        #[arg(long, value_enum, value_name = "OUTPUT", default_value = "text")]
        output: Output,
    },
}

// ── renamed commands: begin (scripts/build/rename-command.py) ──
/// THE RENAMED COMMANDS: old words → the words of today (one word per meaning — the fleet's rule, op/ao
/// docs/md/commands.md "The command groups"). An old name runs as an alias for one release and says the new
/// one; the call is rewritten before the parser, the policy pass and an approval read it. A command of one
/// word has "" as its second word.
const RENAMED_COMMANDS: &[(&[&str; 2], &[&str; 2])] = &[
    (&["retry", "message"], &["rerun", "message"]),
    (&["drop", "message"], &["delete", "message"]),
];

/// The call with a renamed command's old words replaced by today's — the command first, or after `run` /
/// `help`, in either syntax order (object first also in its plural: `partners get`) — and the two names
/// (old, new); `None` when the call uses no old name.
fn renamed(argv: &[String]) -> Option<(Vec<String>, String, String)> {
    let at = usize::from(matches!(argv.first().map(String::as_str), Some("run" | "help")));
    let a = argv.get(at)?.as_str();
    let b = argv.get(at + 1).map(String::as_str).unwrap_or("");
    let object = |word: &str, object: &str| word == object || word.strip_suffix('s') == Some(object);
    let two = RENAMED_COMMANDS.iter().find(|(old, _)| !old[1].is_empty() && ((old[0] == a && old[1] == b) || (old[0] == b && object(a, old[1]))));
    let (old, new, n) = match two {
        Some((old, new)) => (old, new, 2),
        None => RENAMED_COMMANDS.iter().find(|(old, _)| old[1].is_empty() && old[0] == a).map(|(old, new)| (old, new, 1))?,
    };
    let words = |w: &[&str; 2]| w.iter().filter(|x| !x.is_empty()).map(|x| x.to_string()).collect::<Vec<_>>();
    let mut out = argv[..at].to_vec();
    out.extend(words(new));
    out.extend_from_slice(&argv[at + n..]);
    Some((out, words(old).join(" "), words(new).join(" ")))
}

/// A renamed command's old name runs as its words of today: this binary again with the call rewritten,
/// after one line that names the new command.
fn run_renamed() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if let Some((now, old, new)) = renamed(&argv) {
        use std::os::unix::process::CommandExt;
        eprintln!("mail: `{old}` is `aoex mail {new}` now — the old name is an alias for this release only");
        let e = match std::env::current_exe() {
            Ok(exe) => std::process::Command::new(exe).args(&now).exec().to_string(),
            Err(e) => e.to_string(),
        };
        eprintln!("mail: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod renamed_tests {
    use super::{renamed, RENAMED_COMMANDS};

    fn a(words: &[&str]) -> Vec<String> {
        words.iter().filter(|w| !w.is_empty()).map(|w| w.to_string()).collect()
    }

    #[test]
    fn a_renamed_commands_old_name_runs_as_the_new_one() {
        for (old, new) in RENAMED_COMMANDS {
            let (now, was, is) = renamed(&a(&[old[0], old[1], "--flag", "v"])).unwrap();
            assert_eq!(now, a(&[new[0], new[1], "--flag", "v"]));
            assert_eq!((was, is), (a(&old[..]).join(" "), a(&new[..]).join(" ")));
            assert_eq!(renamed(&a(&["run", old[0], old[1]])).unwrap().0, a(&["run", new[0], new[1]]));
            assert_eq!(renamed(&a(&["help", old[0], old[1]])).unwrap().0, a(&["help", new[0], new[1]]));
            if !old[1].is_empty() {
                assert_eq!(renamed(&a(&[old[1], old[0], "--flag", "v"])).unwrap().0, a(&[new[0], new[1], "--flag", "v"]));
                assert_eq!(renamed(&a(&[&format!("{}s", old[1]), old[0]])).unwrap().0, a(&[new[0], new[1]]));
            }
            assert!(renamed(&a(&[new[0], new[1]])).is_none(), "the new name is no old name: {new:?}");
        }
        assert!(renamed(&[]).is_none());
        assert!(renamed(&a(&["get", "policy"])).is_none());
    }
}
// ── renamed commands: end ──

fn main() -> ExitCode {
    // a renamed command's old name: the call rewritten, this binary run again (RENAMED_COMMANDS)
    run_renamed();
    command_spec::release_main!();
    let cli = command_spec::clap_bridge::parse_with_policy::<Cli>();
    match run(cli) {
        Ok(code) => code,
        Err(ops::Fail(code, m)) => {
            eprintln!("{m}");
            ExitCode::from(code)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, ops::Fail> {
    use ops::*;
    let env = Env::here()?;
    match cli.command {
        Top::Set {
            cmd:
                SetCmd::Delivery {
                    mode,
                    provider,
                    host,
                    port,
                    starttls,
                    ssl,
                    smtp_user,
                    password_ref,
                    tls,
                    rate_per_domain,
                    dkim_domain,
                    dkim_selector,
                    dkim_key_ref,
                    dkim_ed25519_selector,
                    dkim_ed25519_key_ref,
                    rate_per_minute,
                    fallback_direct,
                    dry_run,
                    output,
                },
        } => {
            let a = SetDelivery {
                mode,
                provider,
                host,
                port,
                starttls,
                ssl,
                smtp_user,
                password_ref,
                tls,
                rate_per_domain,
                dkim_domain,
                dkim_selector,
                dkim_key_ref,
                dkim_ed25519_selector,
                dkim_ed25519_key_ref,
                rate_per_minute,
                fallback_direct,
            };
            set_delivery(&env, a, dry_run, output)
        }
        Top::Set { cmd: SetCmd::Route { domain, mode, provider, host, port, starttls, ssl, smtp_user, password_ref, dry_run, output } } => {
            let h = HostArgs { provider, host, port, starttls, ssl, smtp_user, password_ref, rate_per_minute: 0 };
            set_route(&env, &domain, mode, h, dry_run, output)
        }
        Top::Create { cmd: CreateCmd::Smarthost { provider, host, port, starttls, ssl, smtp_user, password_ref, rate_per_minute, dry_run, output } } => {
            create_smarthost(&env, HostArgs { provider, host, port, starttls, ssl, smtp_user, password_ref, rate_per_minute }, dry_run, output)
        }
        Top::Delete { cmd: DeleteCmd::Route { domain, dry_run } } => delete_route(&env, &domain, dry_run),
        Top::Delete { cmd: DeleteCmd::Smarthost { host, port, dry_run } } => delete_smarthost(&env, &host, port, dry_run),
        Top::Show { cmd: ShowCmd::Routes { output } } => show_routes(&env, output),
        Top::Show { cmd: ShowCmd::Metrics } => show_metrics(&env),
        Top::Rotate { cmd: RotateCmd::Key { domain, algorithm, selector, switch_after, overlap, dry_run, output } } => rotate_key(&env, &domain, algorithm, &selector, switch_after, overlap, dry_run, output),
        Top::Show { cmd: ShowCmd::Delivery { output } } => show_delivery(&env, output),
        Top::Show { cmd: ShowCmd::Queue { state, output } } => show_queue(&env, state, output),
        Top::Show { cmd: ShowCmd::DmarcReports { from, domain, output } } => show_dmarc_reports(&from, &domain, output),
        Top::Show { cmd: ShowCmd::Dns { domain, output } } => show_dns(&env, &domain, output),
        Top::Show { cmd: ShowCmd::Status { output } } => show_status(&env, output),
        Top::Test { cmd: TestCmd::Delivery { to, from, via, wait_for, probe_port_25, output } } => test_delivery(&env, &to, &from, via, wait_for, probe_port_25, output),
        Top::Rerun { cmd: RerunCmd::Message { id } } => retry_message(&env, &id),
        Top::Delete { cmd: DeleteCmd::Message { id, dry_run } } => drop_message(&env, &id, dry_run),
        Top::Apply { cmd: ApplyCmd::Dns { domain, zone, approval, dry_run, output } } => apply_dns(&env, &domain, &zone, &approval, dry_run, output),
        Top::Serve => serve(env),
        Top::GenMan { out } => gen_man(&out).map(|_| ExitCode::SUCCESS).map_err(|e| Fail(3, e)),
        Top::GenSpecsCli { out } => gen_specs_cli(&out).map(|_| ExitCode::SUCCESS).map_err(|e| Fail(3, e)),
    }
}

fn gen_specs_cli(out: &std::path::Path) -> Result<(), String> {
    use clap::CommandFactory;
    let cmd = command_spec::clap_bridge::with_policy(Cli::command(), "mail");
    let spec = command_spec::clap_bridge::dump(&cmd, "mail", "aoex-mail", false);
    let head = "\
# `mail` — CLI surface spec: the valid commands at every level (a
# level's children live under its `commands:` wrapper) and every
# parameter (help/type/default/env/possible values).
# Generated by the binary's gen-specs-cli verb from the live clap tree —
# the Rust source stays the single definition. Regenerate after any CLI
# surface change (like gen-man).
";
    let yaml = spec.to_spec_yaml().map_err(|e| e.to_string())?;
    let yaml = command_spec::stamp_kind_markers(&yaml, &[], &[]);
    if let Some(parent) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(out, format!("{head}{yaml}")).map_err(|e| e.to_string())?;
    println!("wrote {}", out.display());
    Ok(())
}

fn gen_man(out: &std::path::Path) -> Result<(), String> {
    use clap::CommandFactory;
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    fn write(cmd: &clap::Command, name: &str, out: &std::path::Path) -> Result<(), String> {
        let mut buf = Vec::new();
        clap_mangen::Man::new(cmd.clone().name(name.to_string())).render(&mut buf).map_err(|e| e.to_string())?;
        std::fs::write(out.join(format!("{name}.1")), buf).map_err(|e| e.to_string())?;
        for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
            write(sub, &format!("{name}-{}", sub.get_name()), out)?;
        }
        Ok(())
    }
    write(&command_spec::clap_bridge::with_policy(Cli::command(), "mail"), "aoex-mail", out)
}
