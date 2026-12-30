---
kind: explanation
topic: design
---

# The local mail relay

*Why AO has its own relay, how a message moves through it, and what it never writes down.*

## Why a relay

- Many AO parts send mail: Keycloak's realm mail (password resets, verification), the notifier's mail channel, the families' reports.
- Without a relay each of them would need the provider's host, port, user and password, and each would fail on its own when the provider is away.
- With the relay every sender submits to `127.0.0.1:2525` and knows nothing else; the provider's password lives in the estate's secret store, named by a `safe://` reference, and is read by one process, at send time.
- A message the provider cannot take now waits in the relay's queue instead of being lost by the sender.

## The way of a message

1. A sender connects to the submission address. A client outside `mail.submit.allow` is answered 554 and nothing else is read.
2. MAIL FROM, RCPT TO (at most 100 recipients), DATA (at most `mail.queue.max-size`). STARTTLS and AUTH are not offered: submission is local.
   The listener offers SMTPUTF8 (a UTF-8 address with `MAIL FROM … SMTPUTF8`; a Unicode domain is kept in its ASCII form), DSN (RET, ENVID, NOTIFY, ORCPT) and, to a client on the loopback, REQUIRETLS.
3. The relay adds a Received line (and Date and Message-ID when missing), writes the message and its envelope to the queue (two 0600 files, synced, renamed into place) and only then answers `250 … queued as <id>`.
4. The delivery worker is woken; it also looks at the queue every 30 seconds.
5. One attempt per message: the recipients grouped by their way (a route of their domain, else the mode); per recipient domain (direct) or in one session per smarthost order (provider). Each recipient ends delivered, deferred (4xx, no answer) or failed (5xx, null MX, no such domain).
6. Deferred recipients are tried again after 1 min, 5 min, 15 min, 30 min, 1 h, 2 h, then every 4 h by default (setting `mail.retry.backoff`), until `mail.queue.expiry` (48 h by default).
7. A message with nothing left to try leaves the queue: delivered, or failed into `$AO_DATA/mail/failed` with a bounce notice to `mail.bounce.to` (the null sender; a bounce is never bounced).
8. The sender gets its delivery status notification (RFC 3464, from the null sender): `failed` per refused or expired recipient, one `delayed` after `mail.dsn.delay-after`, `relayed` on NOTIFY=SUCCESS when the next hop offers no DSN; NOTIFY=NEVER none; `mail.dsn.to-sender off` none.

## Direct delivery

- The MX of the recipient domain, asked of `mail.dns.resolver` (else /etc/resolv.conf) by the relay's own DNS client (UDP, TCP when truncated); no MX → the domain's own address (implicit MX); `MX 0 .` → failed at once.
- Exchangers in preference order; the first that answers takes the attempt.
- TLS `opportunistic` by default (setting `mail.direct.tls`; `set delivery --tls` writes one into the delivery file): STARTTLS when the exchanger offers it, its certificate not checked (as public MX practice is); `required`: STARTTLS with a verified certificate, or the recipient is deferred.
- 30 messages a minute per recipient domain by default (setting `mail.direct.rate-per-domain`; `set delivery --rate-per-domain` writes one into the delivery file): a domain past it waits for the next round.
- Throttling: a 421, or a 4xx naming a rate or too many, pauses the domain for `mail.shaping.pause` (300 s), doubling to an hour while it goes on; a paused domain is not connected to. The worker holds one session at a time.
- MTA-STS (setting `mail.mta-sts.enabled`): the policy of `_mta-sts.<domain>` fetched from `https://mta-sts.<domain>/.well-known/mta-sts.txt` with a verified certificate and cached for its max_age; `enforce` = only exchangers matching its `mx` patterns, STARTTLS with a certificate verified for the exchanger's name, else the mail waits; `testing` = tried verified, a failure reported and the mail delivered as without a policy.
- DANE (setting `mail.dane.enabled`): when the resolver says the MX answer and the exchanger's TLSA records are validated (the AD bit — `mail.dns.resolver` must be a validating resolver the node trusts), STARTTLS with a certificate matching a DANE-EE or DANE-TA record, else nothing is sent; DANE comes before MTA-STS.
- `TLS-Required: No` in a message switches MTA-STS and DANE off for it; REQUIRETLS (from the loopback) asks an exchanger authenticated by DANE or MTA-STS enforce that offers REQUIRETLS, else the message fails (5.7.30).
- TLS-RPT (setting `mail.tlsrpt.enabled`): each verified session's result is counted per day and recipient domain; after the day the domains that publish `_smtp._tls` get their RFC 8460 report: a mail through the relay to a `mailto:` address, an HTTPS POST (`application/tlsrpt+gzip`, verified certificate) to an `https:` one.
- SMTPUTF8 and DSN parameters are passed on when the exchanger offers them; a UTF-8 address to one without SMTPUTF8 fails (5.6.7).
- DKIM: when the From domain is the signer's domain (or below it), the message is signed rsa-sha256 — and ed25519-sha256 beside it when an Ed25519 selector is set (RFC 8463) — relaxed/relaxed, over the headers it has of From, To, Cc, Subject, Date, Message-ID, Reply-To, MIME-Version, Content-Type, Content-Transfer-Encoding, In-Reply-To, References.
- The DKIM key's place is OpenBao, through safe: `set delivery` generates it (RSA 2048 by default, setting `mail.dkim.key-bits`) and stores it through `aoex-safe set secret` at `<mail.dkim.store>/<domain>/<selector>#private_key` (`safe://bao/kv/ao/mail/dkim` by default); `--dkim-key-ref` names another reference.
- The selector is `ao1` by default (setting `mail.dkim.selector`) when `--dkim-selector` names none.
- When safe is unavailable, or its store is not in service (OpenBao on AO's own nodes is installed but not initialised), the key goes to the fallback file `$AO_DATA/mail/dkim/<domain>.<selector>.pem` (0600) with MAIL1014W; `show status` says the key is in a file; `set delivery` again moves it into safe and removes the file.
- Key rotation (`aoex mail rotate key`): the new key's record is published first, the old key signs until the switch time, its record stays for the overlap, then `apply dns` removes it.
- Bounces: a recipient that fails (5xx, null MX, no such domain, expiry) is said in a notice from the null sender to `mail.bounce.to` (default `aoops@aomation.de`, the operators' mailbox); a bounce is never bounced.

### Direct delivery as the alternative to the provider

- Direct mode delivers outgoing mail on its own: MX lookup, STARTTLS, DKIM, retries with backoff, bounce notices — no provider involved.
- The default mode is the provider; direct is chosen with `aoex mail set delivery --mode direct --dkim-domain <domain> --dkim-selector <selector>`.
- Its prerequisites, said by `aoex mail show status` (and warned about by `set delivery --mode direct`, MAIL1015W):

| Check | Holds when |
|---|---|
| `outbound-25` | an exchanger of `mail.direct.probe-domain` (aomation.de by default) greets this node on port 25 (connect, greeting, EHLO, QUIT — never a message) |
| `ptr` | every address of `mail.smtp.helo` has `mail.smtp.helo` as its reverse name (set by the hoster) |
| `spf` | the sender domain's SPF record names `a:<helo>` or every address of the node |

- Until all three hold, mail sent directly may be refused or filed as spam: keep the provider.
- The port-25 probe runs on demand only: at `set delivery --mode direct` and at `test delivery --probe-port-25 true`; its result and time are kept in `$AO_DATA/mail/probe-25.json`.
- `show status` never probes: it shows the last result with its time, or "not checked yet"; PTR and SPF are DNS lookups made at each `show status`.

## Provider delivery

- The smarthost: `--provider mailersend` (smtp.mailersend.net:587, STARTTLS) or `--provider smtp --host H --port P`; further smarthosts after it (`create smarthost`) are tried in order when one does not answer or answers 4xx for the whole message; `--fallback-direct true` delivers directly after them; a smarthost's own `rate_per_minute` holds the rest back.
- Routes (`set route`): a recipient domain, or every domain below one, goes direct or through its own smarthost whatever the mode.
- STARTTLS or implicit TLS (`--ssl true`, port 465), always with a verified certificate (the public roots and `mail.tls.ca-file`).
- AUTH PLAIN or LOGIN, only over TLS: a login offered on a plain connection is never sent (the message fails, said in the reason).
- The password is a `safe://` reference only (`set delivery` refuses a value); it is resolved through `aoex-safe` at every attempt, held in memory that is zeroed after, and never printed.
- The provider's API (MailerSend's HTTP sending) is not used: SMTP is enough and keeps the relay provider-neutral.

## DNS records of a sender domain

| Record | Name | Value | Written by |
|---|---|---|---|
| dkim | `<selector>._domainkey.<domain>` | `v=DKIM1; k=rsa; p=<public key>` | `apply dns` (dnsm) |
| spf | `<domain>` | direct: `v=spf1 a:<helo> -all`; provider: its include | `apply dns` when absent; a differing one is left to a person |
| provider-dkim | the provider's | the provider's | by hand (its console) |
| dkim-ed25519 | `<ed25519 selector>._domainkey.<domain>` | `v=DKIM1; k=ed25519; p=<raw public key>` | `apply dns` (dnsm) |
| dkim-old · dkim-retired | the rotated-out selector's | its old value | kept for the overlap, then removed by `apply dns` (`aoex dnsm delete record`) |
| dmarc | `_dmarc.<domain>` | `v=DMARC1; p=quarantine; adkim=r; aspf=r` (policy: setting `mail.dns.dmarc-policy`, quarantine by default), `; rua=mailto:<mail.dns.dmarc-rua>` when set | `apply dns` when absent |
| tlsrpt | `_smtp._tls.<domain>` | `v=TLSRPTv1; rua=mailto:<mail.dns.tlsrpt-rua>` | `apply dns` when the setting names a mailbox; by hand otherwise |
| ptr | the node's address | `mail.smtp.helo` | by hand (the hoster) |

- `show dns` asks the resolver what is published and says present, missing or differs.
- `apply dns` runs `aoex dnsm create record` per missing record, as dnsm's dry run unless `--dry-run false`; a production zone needs dnsm's four eyes (`--changes-approval`).

### When AO cannot write the zone

- `apply dns` needs a dnsm provider for the zone; without one dnsm refuses (DNSM1002E) and `apply dns` says so (MAIL1011W).
- Then the zone's administrator adds the DKIM record by hand, in the DNS provider's console.
- The record: type `TXT`, name `<selector>._domainkey.<domain>` (selector `ao1` by default), value `v=DKIM1; k=rsa; p=<public key>` as one line.
- `aoex mail show dns --domain <domain> --output json` prints the full value; it is the public half of the key, so it is no secret.
- Copy the value from the command's output or from a text file, not from a printed page: a page breaks the long line.
- Check: `dig +short TXT <selector>._domainkey.<domain>` shows the value, and `show dns` says `present`.
- Until the record is published, receivers cannot check the signature; with DMARC `p=reject` or `p=quarantine` on the sender domain they may refuse the mail or put it into spam.
- `show status` does not look at the DKIM record: `direct ready` means port 25, PTR and SPF hold; `show dns` is the check for DKIM.
- After the record is published: `aoex mail test delivery --to <address> --via relay` sends one test mail through the running relay and says the receiving server's answer.

## What is never written down

- The audit and the daemon log carry the message id, the domains, counts, outcomes and redacted reasons.
- A reason from a server is redacted before it is kept: every address becomes `…@domain`, every link `<link>`.
- No local part, subject, body, link, token or password reaches a log, an audit line, a status file or a message of the CLI; `show queue` shows recipients by domain.

## The health contract

| Check | Probe | Says |
|---|---|---|
| `process:uptime` | live | the process runs |
| `queue:writable` | ready | the queue directory takes a file |
| `submission:ehlo` | ready | the submission listener answers EHLO |
| `queue:oldest` | dependency | the oldest waiting message's age; warn past an hour, failed messages kept |
| `delivery:provider` | dependency | provider mode: the smarthost answers its greeting (optional) |

- Served on `mail.health.listen` (127.0.0.1:7474) as application/health+json; `show status` reads it.
- Beside it on the same listener: `GET /metrics`, the delivery metrics in the Prometheus text format (`aoex mail show metrics`; obsv and moni scrape it).

## The recorded live run

- `scripts/live/record-live-run.sh` sends one test mail through the provider (and with `--direct` one directly) on a node and keeps the record in `$AO_DATA/mail/live-runs/`.
- It sends real mail: it runs only with `MAIL_LIVE_GO=yes` and a mailbox the operators read (`MAIL_LIVE_TO`); the delivery file is put back after it.
- This repository holds no such record: the relay is proven against stand-ins only — an SMTP server, a name server and a ClouDNS API (`specs/test/cli/fixtures/standins/`), in the scenarios `provider-smarthost`, `direct-dkim`, `dns-through-dnsm`, `queue-retry-drop`, `routes-failover-metrics` and `dkim-rotate-dsn`.

## What is not built

- The queue of a node waits for its node: no handover to a peer (a design on the Raft substrate).
- DMARC aggregate reports are not received: the relay receives no mail; `mail.dns.dmarc-rua` names the mailbox in the record, and `aoex mail show dmarc-reports` reads the reports saved from it.
- Submission from outside the node network (587 with AUTH over TLS): submission stays on the loopback and the node network.
