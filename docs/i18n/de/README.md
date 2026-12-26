---
translated_from: {source: ../README.md, sha256: f2ef0096c88efa10068061399106ac0566abcb16085d684f79f5759afaae9d2b, lang: de}
---

# mail — das lokale Mail-Relay

**Das eigene Mail-Relay von AO auf einem Knoten: Jeder AO-Absender (die Realm-Mails von Keycloak, der Benachrichtiger, die Familien) liefert an `127.0.0.1:2525` ein; das Relay hält die Nachricht in einer persistenten Queue und stellt sie zu — direkt an die Mail-Exchanger der Empfänger (MX-Abfrage, STARTTLS, DKIM-signiert) oder über den Smarthost eines Providers (zuerst MailerSend), weitere Smarthosts danach der Reihe nach — und wiederholt mit wachsenden Wartezeiten, bis sie zugestellt, abgewiesen oder abgelaufen ist. Nur das Relay weiß, wie Mail den Bestand verlässt.**

- Einlieferung: einfaches SMTP auf dem Loopback und, wenn die eigene Adresse des Knotens hinzugefügt ist, im AO-Knotennetz (192.168.201.0/24); jeder andere Client erhält beim Verbinden 554. Keine Anmeldung, kein TLS bei der Einlieferung, nie ein offenes Relay.
- Die Queue: `$AO_DATA/mail/queue` — zwei Dateien mit 0600 je Nachricht (die Nachricht und ihr Umschlag), synchronisiert und umbenannt, bevor der Client 250 hört.
- Wiederholungen standardmäßig nach 1 min, 5 min, 15 min, 30 min, 1 h, 2 h, dann alle 4 h (Einstellung `mail.retry.backoff`); eine Nachricht, die standardmäßig älter als 48 h ist (Einstellung `mail.queue.expiry`), scheitert; eine gescheiterte Nachricht wird in `$AO_DATA/mail/failed` aufbewahrt, und eine Unzustellbarkeitsnachricht geht an `mail.bounce.to` (Standard `aoops@aomation.de`; `none` = keine Nachricht).
- Zwei Modi: Provider (der Standard) und direkt; ohne gesetzte Zustellung verlässt nichts den Knoten, und Nachrichten warten.
- Direkte Zustellung, die Alternative zum Provider: der MX der Empfängerdomäne (impliziter MX, Null-MX abgewiesen), STARTTLS opportunistisch oder verpflichtend, DKIM rsa-sha256 relaxed/relaxed mit dem Schlüssel des Relays, eine Rate je Empfängerdomäne; ihre Voraussetzungen (ausgehender Port 25, PTR, SPF mit dem Knoten) nennt `show status`; die Probe auf Port 25 (EHLO + QUIT, nie eine Nachricht) läuft nur bei `set delivery --mode direct` und `test delivery --probe-port-25 true`.
- Jede Entscheidung ist eine Einstellung mit funktionierendem Standardwert (`docs/md/configs.md`): Wartezeiten der Wiederholungen, Ablauf, Größe, Lauschadresse, Allowlist, TLS und Rate der Direktzustellung, DKIM-Selektor, Schlüsselgröße und -ablage, DMARC-Richtlinie, Probedomäne, Bounce-Adresse.
- Der Platz des DKIM-Schlüssels ist OpenBao, über safe (`safe://bao/kv/ao/mail/dkim/<domain>/<selector>#private_key`); solange safe keinen Speicher hat, der ihn annimmt — OpenBao ist auf den eigenen Knoten von AO installiert, aber nicht initialisiert —, ist der Schlüssel eine Datei mit 0600 unter `$AO_DATA/mail/dkim`.
- Zustellung über Provider: ein Smarthost (`--provider mailersend` setzt smtp.mailersend.net:587 STARTTLS), weitere mit `create smarthost`, und mit `set route` ein eigener Weg für eine Empfängerdomäne; AUTH nur über TLS; das Passwort ist eine `safe://`-Referenz, die bei jedem Versuch aufgelöst wird — nie in einer Datei, einem Log, einer Audit-Zeile oder einer Nachricht.
- Das Audit (`$AO_DATA/mail/audit.jsonl`, hash-verkettet, 0600) und das JSON-Log des Daemons enthalten IDs, Domänen und Zähler — nie einen Local Part, einen Betreff, einen Text, einen Link oder ein Token.
- Die DNS-Einträge der Absenderdomäne (DKIM, SPF, DMARC; PTR und die des Providers von Hand) nennt `show dns`, und `apply dns` schreibt sie über dnsm.
- Der Health-Vertrag auf `127.0.0.1:7474` (`/health/live`, `/health/ready`, `/health`), daneben die Metriken der Zustellung (`/metrics`).
- Nachgewiesen gegen Ersatz (ein SMTP-Server, ein Nameserver, eine ClouDNS-API): Dieses Repository enthält keinen aufgezeichneten Lauf über einen echten Provider oder zu einem echten Exchanger ([design.md](docs/md/design.md#the-recorded-live-run)).

## Was hier liegt

| Crate | Was sie enthält |
|---|---|
| `mail-core` | der Listener für die Einlieferung, die Queue, der Zustell-Worker, der SMTP-Client (STARTTLS, implizites TLS, AUTH), die MX-Abfrage, DKIM, die Einstellungen und die Zustelldatei, das Audit, die Health-Prüfungen, die DNS-Einträge, die eine Domäne braucht; `testkit`: eine SMTP-Senke |
| `aoex-mail` | `aoex mail set \| show \| test delivery`, `create \| delete smarthost`, `set \| show \| delete route`, `show queue \| dns \| status \| metrics`, `rerun \| delete message`, `apply dns`, `rotate key`, `serve` |

> **Substrat · Plattform** · Art Dienst · Oberflächen: CLI (`aoex mail`), GUI (Estate › Mail), Daemon (`ao-mail.service`)

## Nutzung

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

## Dokumentation

- [design.md](docs/md/design.md) — das Relay, die Queue, die zwei Zustellmodi, DKIM, Secrets, das Audit, der Health-Vertrag
- [commands.md](docs/md/commands.md) — jedes Kommando
- [configs.md](docs/md/configs.md) — die Zustelldatei, die Einstellungen, die Dateien unter AO_DATA, die Ports
- [scripts.md](docs/md/scripts.md) — der Einstiegspunkt, die Shell-Formen der Karten, die Test-Fixtures
- [tests.md](docs/md/tests.md) — die Tests
- Das Runbook für einen Bestand: [mail-relay.md](../ao/docs/md/mail-relay.md)
