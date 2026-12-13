---
kind: explanation
topic: design
---

# The local mail relay

*Why AO has its own relay, how a message moves through it, and what it never writes down.*

## Why a relay

- Many AO parts send mail: Keycloak's realm mail (password resets, verification), the notifier's mail channel, the families' reports.
- Without a relay each of them would need the provider's host, port, user and password, and each would fail on its own when the provider is away.
- With the relay every sender submits to `127.0.0.1:2525` and knows nothing else; the provider's password lives in OpenBao and is read by one process, at send time.
- A message the provider cannot take now waits in the relay's queue instead of being lost by the sender.

## The way of a message

1. A sender connects to the submission address. A client outside `mail.submit.allow` is answered 554 and nothing else is read.
2. MAIL FROM, RCPT TO (at most 100 recipients), DATA (at most `mail.queue.max-size`). STARTTLS and AUTH are not offered: submission is local.
3. The relay adds a Received line (and Date and Message-ID when missing), writes the message and its envelope to the queue (two 0600 files, synced, renamed into place) and only then answers `250 … queued as <id>`.
4. The delivery worker is woken; it also looks at the queue every 30 seconds.
5. One attempt per message: per recipient domain (direct) or in one session (provider). Each recipient ends delivered, deferred (4xx, no answer) or failed (5xx, null MX, no such domain).
6. Deferred recipients are tried again after 1 min, 5 min, 15 min, 30 min, 1 h, 2 h, then every 4 h by default (setting `mail.retry.backoff`), until `mail.queue.expiry` (48 h by default).
7. A message with nothing left to try leaves the queue: delivered, or failed into `$AO_DATA/mail/failed` with a bounce notice to `mail.bounce.to` (the null sender; a bounce is never bounced).

## Direct delivery

- The MX of the recipient domain, asked of `mail.dns.resolver` (else /etc/resolv.conf) by the relay's own DNS client (UDP, TCP when truncated); no MX → the domain's own address (implicit MX); `MX 0 .` → failed at once.
- Exchangers in preference order; the first that answers takes the attempt.
- TLS `opportunistic` by default (setting `mail.direct.tls`; `set delivery --tls` writes one into the delivery file): STARTTLS when the exchanger offers it, its certificate not checked (as public MX practice is); `required`: STARTTLS with a verified certificate, or the recipient is deferred.
- 30 messages a minute per recipient domain by default (setting `mail.direct.rate-per-domain`; `set delivery --rate-per-domain` writes one into the delivery file): a domain past it waits for the next round.
- DKIM: when the From domain is the signer's domain (or below it), the message is signed rsa-sha256, relaxed/relaxed, over the headers it has of From, To, Cc, Subject, Date, Message-ID, Reply-To, MIME-Version, Content-Type, Content-Transfer-Encoding, In-Reply-To, References.
- The DKIM key is kept in OpenBao: `set delivery` generates it (RSA 2048 by default, setting `mail.dkim.key-bits`) and stores it through `aoex-safe set secret` at `<mail.dkim.store>/<domain>/<selector>#private_key` (`safe://bao/kv/ao/mail/dkim` by default); `--dkim-key-ref` names another reference.
- The selector is `ao1` by default (setting `mail.dkim.selector`) when `--dkim-selector` names none.
- When safe is unavailable the key goes to the fallback file `$AO_DATA/mail/dkim/<domain>.<selector>.pem` (0600) with MAIL1014W; `show status` says the key is in a file; `set delivery` again moves it into safe and removes the file.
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

- One smarthost: `--provider mailersend` (smtp.mailersend.net:587, STARTTLS) or `--provider smtp --host H --port P`.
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
| dmarc | `_dmarc.<domain>` | `v=DMARC1; p=quarantine; adkim=r; aspf=r` (policy: setting `mail.dns.dmarc-policy`, quarantine by default) | `apply dns` when absent |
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
