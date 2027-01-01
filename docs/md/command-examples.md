---
kind: reference
title: MAIL — examples of every command
---

# MAIL: examples of every command

18 commands, 48 examples. Find the task in the list, copy the call, change the names.

Names, paths and addresses are examples (`example.com`, `192.0.2.x`, `/srv/demo`). A secret is always a reference (`safe://…`, `file:…`, `env:…`), never a value.

What stands behind an example:

- **tested in** a scenario: the test suite runs a call with these parameters; names and paths are replaced here. *Needs the real system* means the scenario runs only where that system is present.
- **checked against the command's parameters**: every name and value is accepted, but nobody ran this call in a test.

Every parameter of a command: `aoex mail <command> --help`. The tests: [`tests.md`](tests.md).

## Find a task

**Look** (see, changing nothing)

| You want to | Command |
|---|---|
| The delivery: the mode, the smarthost (its password's reference, never a value), direct mode's TLS and rate | [`show delivery`](#mail-show-delivery) |
| What receivers report of the mail that names a sender domain | [`show dmarc-reports`](#mail-show-dmarc-reports) |
| The DNS records a sender domain needs for the delivery | [`show dns`](#mail-show-dns) |
| The delivery metrics the running relay serves on its health listener | [`show metrics`](#mail-show-metrics) |
| The messages in the queue | [`show queue`](#mail-show-queue) |
| The order the relay tries | [`show routes`](#mail-show-routes) |
| The relay: is the daemon running (its health answer), where it listens, the delivery mode | [`show status`](#mail-show-status) |

**Check** (judge whether it is right)

| You want to | Command |
|---|---|
| A test mail through the delivery now | [`test delivery`](#mail-test-delivery) |

**Run** (start or steer work)

| You want to | Command |
|---|---|
| The records a sender domain lacks | [`apply dns`](#mail-apply-dns) |
| A deferred or failed message tried again now | [`rerun message`](#mail-rerun-message) |
| Run the relay | [`serve`](#mail-serve) |

**Make & delete** (AO makes something new, or deletes it)

| You want to | Command |
|---|---|
| A message taken out of the queue for good, its body with it | [`delete message`](#mail-delete-message) |
| A recipient domain's route taken away | [`delete route`](#mail-delete-route) |
| A further smarthost, tried after the provider and the ones before it when they do not answer or answer 4xx | [`create smarthost`](#mail-create-smarthost) |
| A further smarthost taken out of the order | [`delete smarthost`](#mail-delete-smarthost) |

**Change** (change something that exists)

| You want to | Command |
|---|---|
| How the relay delivers | [`set delivery`](#mail-set-delivery) |
| A new DKIM key for the sender domain under a new selector | [`rotate key`](#mail-rotate-key) |
| A recipient domain's own way | [`set route`](#mail-set-route) |

## Look

### mail show delivery

**The delivery: the mode, the smarthost (its password's reference, never a value), direct mode's TLS and rate**

```sh
aoex mail show delivery
```

Result: The text `d=example.net s=ao1 `. Tested in [`dkim-rotate-dsn`](../../specs/test/cli/wf/dkim-rotate-dsn.yaml).

**The answer as JSON, for a script**

```sh
aoex mail show delivery --output json
```

Shows: `--output json`. Tested in [`direct-dkim`](../../specs/test/cli/wf/direct-dkim.yaml).

### mail show dmarc-reports

**What receivers report of the mail that names a sender domain**

```sh
aoex mail show dmarc-reports --from /srv/demo/2.zip
```

Result: Exit 0; 3 nothing there reads as a report. Tested in [`dmarc-reports`](../../specs/test/cli/wf/dmarc-reports.yaml).

**Only this sender domain**

```sh
aoex mail show dmarc-reports --from /srv/demo/box --domain other.example
```

Shows: `--domain`. Result: The text `no report names other.example`. Tested in [`dmarc-reports`](../../specs/test/cli/wf/dmarc-reports.yaml).

**The answer as JSON, for a script**

```sh
aoex mail show dmarc-reports --from /srv/demo/box --output json
```

Shows: `--output json`. Tested in [`dmarc-reports`](../../specs/test/cli/wf/dmarc-reports.yaml).

### mail show dns

**The DNS records a sender domain needs for the delivery**

```sh
aoex mail show dns --domain example.net
```

Result: The text `published: v=spf1 -all`. Tested in [`direct-dkim`](../../specs/test/cli/wf/direct-dkim.yaml).

**The answer as JSON, for a script**

```sh
aoex mail show dns --domain example.net --output json
```

Shows: `--output json`. Tested in [`direct-dkim`](../../specs/test/cli/wf/direct-dkim.yaml).

### mail show metrics

**The delivery metrics the running relay serves on its health listener**

```sh
aoex mail show metrics
```

Result: Exit 0; 1 the relay does not answer (mail.health.listen off or the daemon down). Tested in [`routes-failover-metrics`](../../specs/test/cli/wf/routes-failover-metrics.yaml).

### mail show queue

**The messages in the queue**

```sh
aoex mail show queue
```

Tested in [`direct-dkim`](../../specs/test/cli/wf/direct-dkim.yaml).

**Only one state; the answer as JSON, for a script**

```sh
aoex mail show queue --state failed --output json
```

Shows: `--state failed`, `--output json`. Tested in [`queue-retry-drop`](../../specs/test/cli/wf/queue-retry-drop.yaml).

**Only one state**

```sh
aoex mail show queue --state deferred
```

Shows: `--state deferred`. Tested in [`queue-retry-drop`](../../specs/test/cli/wf/queue-retry-drop.yaml).

### mail show routes

**The order the relay tries**

```sh
aoex mail show routes
```

Result: Exit 0; 3 the delivery file does not hold. Tested in [`routes-failover-metrics`](../../specs/test/cli/wf/routes-failover-metrics.yaml).

**The answer as JSON, for a script**

```sh
aoex mail show routes --output json
```

Shows: `--output json`. Checked against the command's parameters.

### mail show status

**The relay: is the daemon running (its health answer), where it listens, the delivery mode**

```sh
aoex mail show status
```

Result: Exit 0 when the relay answers ready; 1 when it does not (the rest is still shown). Tested in [`dkim-rotate-dsn`](../../specs/test/cli/wf/dkim-rotate-dsn.yaml).

**The answer as JSON, for a script**

```sh
aoex mail show status --output json
```

Shows: `--output json`. Tested in [`relay-health-contract`](../../specs/test/cli/wf/relay-health-contract.yaml).

## Check

### mail test delivery

**A test mail through the delivery now**

```sh
aoex mail test delivery --to ops@example.org
```

Result: The text `is delivered`. Tested in [`provider-smarthost`](../../specs/test/cli/wf/provider-smarthost.yaml).

**It is submitted to the running relay's listener like any sender's mail and the relay's outcome waited for**

```sh
aoex mail test delivery --to ops@example.net --via relay --wait-for 20
```

Shows: `--via relay`, `--wait-for`. Result: The text `is delivered`. Tested in [`relay-health-contract`](../../specs/test/cli/wf/relay-health-contract.yaml).

**First probe outbound port 25**

```sh
aoex mail test delivery --to ops@example.net --probe-port-25 true
```

Shows: `--probe-port-25 true`. Tested in [`direct-dkim`](../../specs/test/cli/wf/direct-dkim.yaml).

## Run

### mail apply dns

**The records a sender domain lacks**

```sh
aoex mail apply dns --domain example.net
```

Result: Exit 0; 1 a record dnsm did not write; 3 refused. Tested in [`dns-through-dnsm`](../../specs/test/cli/wf/dns-through-dnsm.yaml).

**Make the change**

```sh
aoex mail apply dns --domain example.net --dry-run false
```

Shows: `--dry-run false`. Tested in [`dns-through-dnsm`](../../specs/test/cli/wf/dns-through-dnsm.yaml).

**The answer as JSON, for a script**

```sh
aoex mail apply dns --domain example.com --output json
```

Shows: `--output json`. Checked against the command's parameters.

### mail rerun message

**A deferred or failed message tried again now**

```sh
aoex mail rerun message --id ../../etc
```

Result: Exit 0; 3 no such message. Tested in [`queue-retry-drop`](../../specs/test/cli/wf/queue-retry-drop.yaml).

### mail serve

**Run the relay**

```sh
aoex mail serve
```

Result: Exit 3 when it cannot start (an address taken, the delivery file broken, the data directory not writable). Tested in [`relay-health-contract`](../../specs/test/cli/wf/relay-health-contract.yaml).

## Make & delete

### mail delete message

**A message taken out of the queue for good, its body with it**

```sh
aoex mail delete message --id ../../etc
```

Result: Exit 0; 3 no such message. Checked against the command's parameters.

**Make the change**

```sh
aoex mail delete message --id 20261208140102-1a2b3c4d --dry-run false
```

Shows: `--dry-run false`. Checked against the command's parameters.

### mail delete route

**A recipient domain's route taken away**

```sh
aoex mail delete route --domain example.net
```

Result: Exit 0; 3 no such route. Tested in [`routes-failover-metrics`](../../specs/test/cli/wf/routes-failover-metrics.yaml).

**Make the change**

```sh
aoex mail delete route --domain example.net --dry-run false
```

Shows: `--dry-run false`. Tested in [`routes-failover-metrics`](../../specs/test/cli/wf/routes-failover-metrics.yaml).

### mail create smarthost

**A further smarthost, tried after the provider and the ones before it when they do not answer or answer 4xx**

```sh
aoex mail create smarthost --host 192.0.2.10 --port 8443 --starttls false
```

Shows: `--host`, `--port`, `--starttls false`. Result: The text `is fallback 1`. Tested in [`routes-failover-metrics`](../../specs/test/cli/wf/routes-failover-metrics.yaml).

**See what would happen, and change nothing**

```sh
aoex mail create smarthost --host 192.0.2.10 --port 8443 --starttls false --dry-run true
```

Shows: `--dry-run true`. Result: What it would do; nothing is changed. Tested in [`routes-failover-metrics`](../../specs/test/cli/wf/routes-failover-metrics.yaml).

**The answer as JSON, for a script**

```sh
aoex mail create smarthost --output json
```

Shows: `--output json`. Checked against the command's parameters.

**The profile: mailersend (its host, port 587**

```sh
aoex mail create smarthost --provider smtp
```

Shows: `--provider`. Checked against the command's parameters.

### mail delete smarthost

**A further smarthost taken out of the order**

```sh
aoex mail delete smarthost --host 192.0.2.10 --port 8443
```

Shows: `--host`, `--port`. Result: Exit 0; 3 no such further smarthost. Tested in [`routes-failover-metrics`](../../specs/test/cli/wf/routes-failover-metrics.yaml).

**Make the change**

```sh
aoex mail delete smarthost --host 192.0.2.10 --port 8443 --dry-run false
```

Shows: `--dry-run false`. Result: The text `left the order`. Tested in [`routes-failover-metrics`](../../specs/test/cli/wf/routes-failover-metrics.yaml).

## Change

### mail set delivery

**How the relay delivers**

```sh
aoex mail set delivery --mode direct
```

Result: Exit 0; 3 refused (a password that is no safe:// reference, a provider without a host). Tested in [`provider-smarthost`](../../specs/test/cli/wf/provider-smarthost.yaml).

**See what would happen, and change nothing**

```sh
aoex mail set delivery --mode direct --dkim-domain example.net --dkim-selector ao1 --dry-run true
```

Shows: `--dkim-domain`, `--dkim-selector`, `--dry-run true`. Result: The text `the DKIM key would be kept in safe at safe://bao/kv/ao/mail/dkim/example.net/ao1#private_key`. Tested in [`direct-dkim`](../../specs/test/cli/wf/direct-dkim.yaml).

**The answer as JSON, for a script**

```sh
aoex mail set delivery --mode direct --dkim-domain example.net --dkim-selector ao1 --output json
```

Shows: `--output json`. Tested in [`direct-dkim`](../../specs/test/cli/wf/direct-dkim.yaml).

**For mode `provider`: through a smarthost; The provider's profile**

```sh
aoex mail set delivery \
  --mode provider \
  --provider mailersend \
  --smtp-user MS_test@example.net \
  --password-ref 'safe://bao/kv/ao/mail/mailersend#password' \
  --dry-run true \
  --output json
```

Shows: `--mode provider`, `--provider`, `--smtp-user`, `--password-ref`. Result: The text `the DKIM key would be kept in safe at safe://bao/kv/ao/mail/dkim/example.net/ao1#private_key`. Tested in [`provider-smarthost`](../../specs/test/cli/wf/provider-smarthost.yaml).

**Switch off `--starttls`; on another host**

```sh
aoex mail set delivery \
  --mode provider \
  --provider smtp \
  --host 192.0.2.10 \
  --port 8443 \
  --starttls false
```

Shows: `--host`, `--port`, `--starttls false`. Tested in [`provider-smarthost`](../../specs/test/cli/wf/provider-smarthost.yaml).

**A call that is refused**

```sh
aoex mail set delivery --mode direct --host smtp.example.org
```

Shows: a call the command does not accept. Result: The text `are provider mode's`. Tested in [`direct-dkim`](../../specs/test/cli/wf/direct-dkim.yaml).

### mail rotate key

**A new DKIM key for the sender domain under a new selector**

```sh
aoex mail rotate key --domain example.net --selector ao2
```

Result: Exit 0; 3 refused (no DKIM signer for the domain, the selector in use). Tested in [`dkim-rotate-dsn`](../../specs/test/cli/wf/dkim-rotate-dsn.yaml).

**See what would happen, and change nothing**

```sh
aoex mail rotate key --domain example.net --selector ao2 --dry-run true
```

Shows: `--dry-run true`. Result: What it would do; nothing is changed. Tested in [`dkim-rotate-dsn`](../../specs/test/cli/wf/dkim-rotate-dsn.yaml).

**For algorithm `ed25519`**

```sh
aoex mail rotate key --domain example.com --selector ao2 --algorithm ed25519
```

Shows: `--algorithm ed25519`. Checked against the command's parameters.

**Refused: has no DKIM signer**

```sh
aoex mail rotate key --domain example.org --selector x1
```

Shows: a call the command does not accept. Result: The text `has no DKIM signer`. Tested in [`dkim-rotate-dsn`](../../specs/test/cli/wf/dkim-rotate-dsn.yaml).

### mail set route

**A recipient domain's own way**

```sh
aoex mail set route --domain example.net --mode direct
```

Result: Exit 0; 3 refused (a password that is no safe:// reference, provider mode without a smarthost). Tested in [`routes-failover-metrics`](../../specs/test/cli/wf/routes-failover-metrics.yaml).

**See what would happen, and change nothing**

```sh
aoex mail set route --domain example.net --mode direct --dry-run true
```

Shows: `--dry-run true`. Result: What it would do; nothing is changed. Tested in [`routes-failover-metrics`](../../specs/test/cli/wf/routes-failover-metrics.yaml).

**A smarthost (--host, or the delivery's smarthosts when none is named**

```sh
aoex mail set route --domain example.com --mode provider
```

Shows: `--mode provider`. Checked against the command's parameters.

**The answer as JSON, for a script**

```sh
aoex mail set route --domain example.com --mode direct --output json
```

Shows: `--output json`. Checked against the command's parameters.

**A call that is refused**

```sh
aoex mail set route --domain example.net --mode direct --host smtp.example.org
```

Shows: a call the command does not accept. Result: The text `a provider route's`. Tested in [`routes-failover-metrics`](../../specs/test/cli/wf/routes-failover-metrics.yaml).

## Without an example

- `delete policy`, `get policy`, `set policy`: the same in every family
