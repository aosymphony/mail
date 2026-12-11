---
kind: reference
topic: commands
---

# MAIL commands

*Every command of the mail family, `aoex mail` (binary `aoex-mail`). Sources: the clap tree in `cli/src/main.rs`, the generated surface spec `specs/run/cli/cli.yaml`, the cards in `specs/run/wf/atomic/`.*

## How the commands are classified

| Command | Sub-command | Group | Purpose |
|---|---|---|---|
| `set` | `delivery` | execute | how the relay delivers: direct or a provider, TLS, rate, the DKIM signer |
| `show` | `delivery` | execute | the delivery file, the password as its reference |
| `show` | `queue` | execute | the waiting and failed messages, recipients by domain |
| `show` | `dns` | execute | the records a sender domain needs, against what is published |
| `show` | `status` | execute | the relay: listener, health, last delivery, queue counts |
| `test` | `delivery` | execute | a test mail, delivered now or through the running relay |
| `retry` | `message` | execute | a waiting or failed message tried again now |
| `drop` | `message` | execute | a message taken out of the queue |
| `apply` | `dns` | execute | the missing records written through dnsm |
| `serve` | — | execute | the relay daemon (the unit ao-mail) |
| `set` | `policy` | govern | a parameter policy of a command |
| `get` | `policy` | govern | the stored policies |

- Every command is **atomic**: one compiled command, one generated card in `specs/run/wf/atomic/`.
- `show` changes nothing; `test delivery` sends one mail (it is the probe of the delivery path).
- `set delivery` and `drop message` are dry runs when `--dry-run` is given (`drop message` unless `--dry-run false`); `apply dns` is dnsm's dry run unless `--dry-run false`.
- Every command takes `--output text | json | yaml` where it prints a result (default text).
- Exit: 0 · 1 not delivered, the relay not ready · 2 usage · 3 refused (an argument, the delivery file, a message not there, the relay refusing).
- Every change is a line of the audit `$AO_DATA/mail/audit.jsonl` (domains and counts only).

## set delivery

```sh
aoex mail set delivery --mode direct|provider [--provider mailersend|smtp] [--host H] [--port P] [--starttls true|false] [--ssl true|false] [--smtp-user U] [--password-ref safe://…] [--tls opportunistic|required] [--rate-per-domain N] [--dkim-domain D] [--dkim-selector S] [--dkim-key-ref R] [--dry-run] [--output …]
```

- `--mode` is a must: `direct` (the recipients' exchangers) or `provider` (a smarthost).
- Provider mode: `--provider mailersend` fills host, port and STARTTLS; `--provider smtp` needs `--host`; `--port 0` = the profile's or 587 (465 with `--ssl true`).
- `--password-ref` takes a `safe://` reference only; a value is refused (MAIL1002E) and never echoed.
- Direct mode: `--tls` (default `setting` = the setting `mail.direct.tls`, opportunistic by default) and `--rate-per-domain` (default 0 = the setting `mail.direct.rate-per-domain`, 30 a minute by default); an explicit value is written into the delivery file; provider flags are refused there.
- `--dkim-domain` names the signer; `--dkim-selector` defaults to the setting `mail.dkim.selector` (ao1); without `--dkim-key-ref` an RSA key (2048 bits by default, setting `mail.dkim.key-bits`) is generated and stored in safe at `<mail.dkim.store>/<domain>/<selector>#private_key` (`safe://bao/kv/ao/mail/dkim` by default; the one already there is kept).
- Safe unavailable: the key goes to `$AO_DATA/mail/dkim/<domain>.<selector>.pem` (0600) with MAIL1014W; `set delivery` again moves it into safe and removes the file.
- `--mode direct` probes outbound port 25 (an exchanger of `mail.direct.probe-domain`, aomation.de by default: connect, EHLO, QUIT — never a message), stores the result for `show status`, checks PTR and SPF, and warns MAIL1015W naming what is missing.
- Writes `$AO_HOME/config/mail/mail.yaml` (0640); the running relay reads it at its next delivery.

## show delivery

```sh
aoex mail show delivery [--output …]
```

- The mode, the smarthost or direct mode's TLS and rate, the login (the password as its reference), the DKIM signer and whether its key is there.
- No delivery file: provider without a smarthost, said as the default — nothing leaves until `set delivery`.

## show queue

```sh
aoex mail show queue [--state all|queued|deferred|failed] [--output …]
```

- ID, STATE, AGE, ATTEMPTS, NEXT, RECIPIENTS (by domain), SIZE, REASON (redacted).
- JSON: `count`, `messages[]` with the same fields and counts of delivered, waiting and failed recipients.

## show dns

```sh
aoex mail show dns --domain D [--output …]
```

- `--domain` is a must: the sender domain.
- One row per record: KIND, NAME, TYPE, STATE (present, missing, differs, by hand), VALUE, and the published value when it differs.
- The values come from the delivery file: the DKIM key's public half, the SPF of the mode, DMARC `p=quarantine` by default (setting `mail.dns.dmarc-policy`).

## show status

```sh
aoex mail show status [--output …]
```

- The relay: whether the submission address answers, the health answer, the mode (and whether a delivery is set), the last delivery's outcome and time (state.json), the queue counts, where bounce notices go.
- The DKIM key: in safe (and whether it resolves now) or in the fallback file (safe was unavailable when it was made).
- Direct delivery's prerequisites, each ok or MISSING: `outbound-25` (the last stored port-25 probe with its time, or "not checked yet" — `show status` never probes; `set delivery --mode direct` and `test delivery --probe-port-25 true` do), `ptr` (the addresses of `mail.smtp.helo` reverse to it), `spf` (the sender domain's SPF names `a:<helo>` or the node's addresses).
- JSON: `delivery_set`, `bounce_to`, `dkim_key{store, ref|path}`, `direct{ready, checks[{name, ok, said}]}` besides the relay's fields.
- Exit 1 when the relay does not answer or is not ready.

## test delivery

```sh
aoex mail test delivery --to ADDR [--from ADDR] [--via now|relay] [--wait-for SECONDS] [--probe-port-25 true|false] [--output …]
```

- `--to` is a must; `--from` defaults to `noreply@` the DKIM domain, else `noreply@` the HELO name.
- `--via now` (default): this command queues the test mail and makes one attempt at once on the relay's delivery path (no daemon needed).
- `--via relay`: the mail is submitted to the running relay's listener, like any sender's, and the relay's outcome waited for (`--wait-for`, 30 s).
- Exit 0 delivered (MAIL1008I); 1 deferred, failed or no outcome in time (MAIL1007E with the redacted reason); 3 a bad address or the relay refusing (MAIL1012E, MAIL1013E).
- A deferred test mail stays in the queue for the relay.
- `--probe-port-25 true` first probes outbound port 25 (an exchanger of `mail.direct.probe-domain`: connect, EHLO, QUIT — never a message), says MAIL1016I or MAIL1017W and stores the result for `show status`; false (the default) = no probe.

## retry message

```sh
aoex mail retry message --id ID [--output …]
```

- A deferred message's next attempt becomes now; a failed one goes back to the queue with its failed recipients waiting again.

## drop message

```sh
aoex mail drop message --id ID [--dry-run true|false] [--output …]
```

- A dry run unless `--dry-run false`; the message and its envelope are removed from the queue or the failed messages.
- A message not there: MAIL1005E, exit 3.

## apply dns

```sh
aoex mail apply dns --domain D [--zone Z] [--changes-approval ID] [--dry-run true|false] [--output …]
```

- Per missing writable record (dkim, spf, dmarc): `aoex dnsm create record --zone Z --name <name>. --type TXT --value V`, as dnsm's dry run unless `--dry-run false`.
- `--zone` defaults to the domain; `--changes-approval` is passed to dnsm for a production zone.
- A record that differs is not written (MAIL1011W): a person decides; provider-dkim and ptr are by hand.
- `AO_MAIL_DNSM_AOEX` names the program (default `aoex`).

## serve

```sh
aoex mail serve
```

- The relay daemon: the submission listener(s) of `mail.submit.listen`, the health listener, the delivery worker; JSON log lines on stderr (the journal under systemd).
- Stops on SIGTERM; messages in the queue stay for the next start.

## set policy · get policy

```sh
aoex mail set policy --command "show queue" --name failed-json --state failed --output json
aoex mail get policy --command "show queue" --name failed-json
```

- The fleet's parameter policies: a named set of a command's parameters, used with `--policy NAME`.
