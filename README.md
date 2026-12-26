# mail — the local mail relay

**AO's own mail relay on a node: every AO sender (Keycloak's realm mail, the notifier, the families) submits to `127.0.0.1:2525`; the relay keeps the message in a persistent queue and delivers it — directly to the recipients' exchangers (MX lookup, STARTTLS, DKIM-signed) or through a provider's smarthost (MailerSend first), further smarthosts tried in order after it — retrying with backoff until it is delivered, refused or expired. Only the relay knows how mail leaves the estate.**

- Submission: plain SMTP on the loopback and, when the node's own address is added, the AO node network (192.168.201.0/24); every other client is answered 554 at connect. No login, no TLS on submission, never an open relay.
- The queue: `$AO_DATA/mail/queue` — two 0600 files per message (the message and its envelope), synced and renamed before the client hears 250.
- Retries 1 min, 5 min, 15 min, 30 min, 1 h, 2 h, then every 4 h by default (setting `mail.retry.backoff`); a message older than 48 h by default (setting `mail.queue.expiry`) fails; a failed message is kept in `$AO_DATA/mail/failed`, and a bounce notice goes to `mail.bounce.to` (default `aoops@aomation.de`; `none` = no notice).
- Two modes: provider (the default) and direct; with no delivery set nothing leaves and messages wait.
- Direct delivery, the alternative to the provider: the recipient domain's MX (implicit MX, null MX refused), STARTTLS opportunistic or required, DKIM rsa-sha256 relaxed/relaxed with the relay's key, a rate per recipient domain; its prerequisites (outbound port 25, PTR, SPF naming the node) are said by `show status`; the port-25 probe (EHLO + QUIT, never a message) runs only at `set delivery --mode direct` and `test delivery --probe-port-25 true`.
- Every decision is a setting with a working default (`docs/md/configs.md`): retry waits, expiry, size, listen address, allow list, direct TLS and rate, DKIM selector, key size and store, DMARC policy, probe domain, bounce address.
- The DKIM key's place is OpenBao, through safe (`safe://bao/kv/ao/mail/dkim/<domain>/<selector>#private_key`); while safe has no store that takes it — OpenBao on AO's own nodes is installed but not initialised — the key is a 0600 file under `$AO_DATA/mail/dkim`.
- Provider delivery: a smarthost (`--provider mailersend` fills smtp.mailersend.net:587 STARTTLS), further ones with `create smarthost`, and a recipient domain's own way with `set route`; AUTH only over TLS; the password is a `safe://` reference resolved at every attempt — never in a file, a log, an audit line or a message.
- The audit (`$AO_DATA/mail/audit.jsonl`, hash-chained, 0600) and the daemon's JSON log hold ids, domains and counts — never a local part, a subject, a body, a link or a token.
- The sender domain's DNS records (DKIM, SPF, DMARC; PTR and the provider's own by hand) are said by `show dns` and written through dnsm by `apply dns`.
- The health contract on `127.0.0.1:7474` (`/health/live`, `/health/ready`, `/health`), beside it the delivery metrics (`/metrics`).
- Proven against stand-ins (an SMTP server, a name server, a ClouDNS API): this repository holds no recorded run through a real provider or to a real exchanger ([design.md](docs/md/design.md#the-recorded-live-run)).

## What is here

| Crate | What it holds |
|---|---|
| `mail-core` | the submission listener, the queue, the delivery worker, the SMTP client (STARTTLS, implicit TLS, AUTH), the MX lookup, DKIM, the settings and the delivery file, the audit, the health checks, the DNS records a domain needs; `testkit`: an SMTP sink |
| `aoex-mail` | `aoex mail set \| show \| test delivery`, `create \| delete smarthost`, `set \| show \| delete route`, `show queue \| dns \| status \| metrics`, `rerun \| delete message`, `apply dns`, `rotate key`, `serve` |

> **substrate · platform** · kind service · surfaces: CLI (`aoex mail`), GUI (Estate › Mail), daemon (`ao-mail.service`)

## Usage

```sh
aoex mail set delivery --mode provider --provider mailersend --smtp-user MS_x@aomation.net --password-ref 'safe://bao/kv/ao/mail/mailersend#password'
aoex mail set delivery --mode direct --dkim-domain aomation.net --dkim-selector ao1
aoex mail show delivery
aoex mail show dns --domain aomation.net
aoex mail apply dns --domain aomation.net
aoex mail test delivery --to info@aomation.de --via relay
aoex mail show queue --state failed
aoex mail rerun message --id 20261208140102-1a2b3c4d
aoex mail delete message --id 20261208140102-1a2b3c4d --dry-run false
aoex mail show status
```

## Documentation

- [design.md](docs/md/design.md) — the relay, the queue, the two delivery modes, DKIM, secrets, the audit, the health contract
- [commands.md](docs/md/commands.md) — every command
- [configs.md](docs/md/configs.md) — the delivery file, the settings, the files under AO_DATA, the ports
- [scripts.md](docs/md/scripts.md) — the entry point, the shell forms of the cards, the test fixtures
- [tests.md](docs/md/tests.md) — the tests
- The runbook for an estate: [mail-relay.md](../ao/docs/md/mail-relay.md)
