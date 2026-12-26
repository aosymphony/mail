---
kind: reference
topic: configs
---

# MAIL configuration

*Where the relay finds how to deliver, its settings, and what it keeps.*

## The files

| File | What | Who writes it |
|---|---|---|
| `$AO_HOME/config/mail/mail.yaml` | the delivery: mode, smarthost, password reference, TLS, rate, DKIM signer (0640) | `aoex mail set delivery` |
| `$AO_HOME/config/mail/mail.env` | the settings (below) | `aoex cfgs set key` |
| `$AO_DATA/mail/queue/<id>.eml` · `<id>.json` | a waiting message and its envelope (0600) | the relay |
| `$AO_DATA/mail/failed/<id>.eml` · `<id>.json` | a failed message, kept for `rerun message` or `delete message` | the relay |
| OpenBao `safe://bao/kv/ao/mail/dkim/<domain>/<selector>#private_key` | the DKIM private key (the default store, once OpenBao is in service) | `aoex mail set delivery` (through `aoex-safe set secret`) |
| `$AO_DATA/mail/dkim/<domain>.<selector>.pem` | the DKIM private key's fallback (0600), only while safe is unavailable | `aoex mail set delivery` |
| `$AO_DATA/mail/audit.jsonl` | the audit (0600, hash-chained): ids, domains, counts, outcomes | the relay and the commands |
| `$AO_DATA/mail/state.json` | the relay's last delivery and its start, for `show status` | the relay |
| `$AO_DATA/mail/mta-sts/<domain>.json` | a recipient domain's MTA-STS policy, cached for its max_age | the relay |
| `$AO_DATA/mail/tlsrpt/<YYYY-MM-DD>.json` · `<day>.sent` | the day's TLS results per recipient domain; the mark that its reports went | the relay |

## mail.yaml

```yaml
mode: provider
provider:
  name: mailersend
  host: smtp.mailersend.net
  port: 587
  starttls: true
  ssl: false
  smtp_user: MS_xxxxxx@aomation.net
  password_ref: safe://bao/kv/ao/mail/mailersend#password
direct:              # optional: without it the settings mail.direct.tls and mail.direct.rate-per-domain hold
  tls: required
  rate_per_domain: 10
fallbacks:           # optional: further smarthosts in order (`aoex mail create smarthost`)
  - name: smtp
    host: smtp2.example.net
    port: 587
    starttls: true
    ssl: false
    smtp_user: relay
    password_ref: safe://bao/kv/ao/mail/smtp2#password
    rate_per_minute: 60
fallback_direct: false   # true: direct when every smarthost failed for now
routes:              # optional: a recipient domain's own way (`aoex mail set route`)
  - domain: aomation.de
    mode: direct
dkim:
  domain: aomation.net
  selector: ao1
  key_ref: ''
```

- No file: provider mode with no smarthost — nothing leaves, messages wait (deferred) until `aoex mail set delivery`; `show status` says so.
- `password_ref` is a `safe://` reference only; the relay refuses a file holding anything else.
- `key_ref`: written by `set delivery` — the default reference in safe; empty only while the key is in the fallback file (`show status` says so; `set delivery` again moves it into safe).

## The settings

| Key | Environment | Default | What |
|---|---|---|---|
| `mail.config.file` | `AO_MAIL_CONFIG_FILE` | `$AO_HOME/config/mail/mail.yaml` | the delivery file |
| `mail.submit.listen` | `AO_MAIL_SUBMIT_LISTEN` | `127.0.0.1:2525` | the submission address(es), comma-separated |
| `mail.submit.allow` | `AO_MAIL_SUBMIT_ALLOW` | `127.0.0.0/8, ::1/128, 192.168.201.0/24` | who may submit |
| `mail.health.listen` | `AO_MAIL_HEALTH_LISTEN` | `127.0.0.1:7474` | the health contract; `off` = none |
| `mail.queue.expiry` | `AO_MAIL_QUEUE_EXPIRY` | `172800` | seconds a message may wait |
| `mail.queue.max-size` | `AO_MAIL_QUEUE_MAX_SIZE` | `10485760` | the largest message in bytes |
| `mail.bounce.to` | `AO_MAIL_BOUNCE_TO` | `aoops@aomation.de` | where a failed message's notice goes; `none` = no notice |
| `mail.direct.probe-domain` | `AO_MAIL_DIRECT_PROBE_DOMAIN` | `aomation.de` | whose exchanger the on-demand port-25 probe greets (EHLO, QUIT — no mail) |
| `mail.retry.backoff` | `AO_MAIL_RETRY_BACKOFF` | `60,300,900,1800,3600,7200,14400` | seconds between attempts; the last repeats until the expiry |
| `mail.direct.tls` | `AO_MAIL_DIRECT_TLS` | `opportunistic` | direct mode's TLS unless the delivery file names one (`required`) |
| `mail.direct.rate-per-domain` | `AO_MAIL_DIRECT_RATE_PER_DOMAIN` | `30` | direct mode's messages a minute per recipient domain unless the delivery file names one |
| `mail.dkim.selector` | `AO_MAIL_DKIM_SELECTOR` | `ao1` | the selector when `set delivery` names none |
| `mail.dkim.key-bits` | `AO_MAIL_DKIM_KEY_BITS` | `2048` | the size of a generated DKIM key (2048, 3072, 4096) |
| `mail.dkim.store` | `AO_MAIL_DKIM_STORE` | `safe://bao/kv/ao/mail/dkim` | where generated DKIM keys are kept in safe |
| `mail.dns.dmarc-policy` | `AO_MAIL_DNS_DMARC_POLICY` | `quarantine` | the DMARC policy `apply dns` writes for a domain with none |
| `mail.smtp.helo` | `AO_MAIL_SMTP_HELO` | the host name | the relay's name toward other servers |
| `mail.smtp.timeout` | `AO_MAIL_SMTP_TIMEOUT` | `60` | seconds per SMTP step |
| `mail.direct.mx-port` | `AO_MAIL_DIRECT_MX_PORT` | `25` | the exchangers' port |
| `mail.dns.resolver` | `AO_MAIL_DNS_RESOLVER` | /etc/resolv.conf | the DNS servers of the MX lookup |
| `mail.tls.ca-file` | `AO_MAIL_TLS_CA_FILE` | empty (public roots) | extra trusted certificate authorities |
| `mail.mta-sts.enabled` | `AO_MAIL_MTA_STS_ENABLED` | `on` | recipient domains' MTA-STS policies looked up and enforced |
| `mail.mta-sts.port` | `AO_MAIL_MTA_STS_PORT` | `443` | the policy host's HTTPS port (another only for a test) |
| `mail.dane.enabled` | `AO_MAIL_DANE_ENABLED` | `on` | DANE: TLSA records enforced when the resolver says they are validated (AD bit) |
| `mail.tlsrpt.enabled` | `AO_MAIL_TLSRPT_ENABLED` | `on` | the daily TLS reports to recipient domains that publish `_smtp._tls` (mailto: by mail, https: by POST) |
| `mail.tlsrpt.org` | `AO_MAIL_TLSRPT_ORG` | the HELO name | the organisation the TLS reports name |
| `mail.shaping.pause` | `AO_MAIL_SHAPING_PAUSE` | `300` | the first pause of a throttling domain in seconds; it doubles to an hour |
| `mail.dsn.to-sender` | `AO_MAIL_DSN_TO_SENDER` | `on` | delivery status notifications to the envelope sender |
| `mail.dsn.delay-after` | `AO_MAIL_DSN_DELAY_AFTER` | `14400` | seconds after which a waiting message brings its sender one delay notice |
| `mail.dns.dmarc-rua` | `AO_MAIL_DNS_DMARC_RUA` | empty (no rua) | the mailbox the DMARC record names for aggregate reports |
| `mail.dns.tlsrpt-rua` | `AO_MAIL_DNS_TLSRPT_RUA` | empty (no record) | the mailbox the sender domain's `_smtp._tls` record names |

- The catalogue is `specs/configs/settings.yaml`; `aoex cfgs help mail` shows it.
- The relay reads the settings at its start: restart `ao-mail.service` after a change.
- Each is a declared setting: `aoex cfgs set key --key <key> --value <value> --family mail` changes it, the Configuration window shows it with its default.
- `$AO_DATA/mail/probe-25.json` holds the last port-25 probe (its time, ok, what was said); `show status` reads it, never probes.

<!-- GENERATED by ao-ao/scripts/build/gen-firewall-docs.py — do not edit; source: specs/deploy/host/ports.yaml -->
## Firewall configuration

The ports the mail family listens on, and what opens them.
The zone, the GUI and REST port blocks, the services `ao-gui` and `ao-api`, and opening or checking a port by hand are the same for every family: [the fleet's firewall](../../../ao/docs/md/firewall.md).

| port | proto | what | binds by default | opened by |
|---|---|---|---|---|
| 2525 | tcp | the local mail relay's submission (ao-mail.service, aoex mail serve) — plain SMTP, no login; clients from mail.submit.allow only | 127.0.0.1 (the setting `mail.submit.listen`; add the node's address on the AO node network for other nodes' senders) | loopback: nothing to open; the node address: a rich rule for the zone aonodes only (192.168.201.0/24) — never public |
| 7474 | tcp | the mail relay's health answers (/health, /health/live, /health/ready) | 127.0.0.1 (the setting `mail.health.listen`) | loopback only: nothing to open |

- Outbound: direct delivery connects to the recipients' exchangers on port 25 (the node's outbound rules must allow it); provider mode to the smarthost (587 or 465).
<!-- END GENERATED firewall -->
