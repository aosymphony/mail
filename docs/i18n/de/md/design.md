---
kind: explanation
topic: design
translated_from: {source: md/design.md, sha256: 92e4e4821d5fae31706c3cb5b2bbf2624000c4f0f2914d21eb7b68d1a29fd9be, lang: de}
---

# Das lokale Mail-Relay

*Warum AO ein eigenes Relay hat, wie eine Nachricht hindurchläuft und was es nie aufschreibt.*

## Warum ein Relay

- Viele Teile von AO senden Mail: die Realm-Mail von Keycloak (Passwort-Rücksetzungen, Verifizierung), der Mail-Kanal des Benachrichtigers, die Berichte der Familien.
- Ohne Relay bräuchte jeder davon Host, Port, Benutzer und Passwort des Providers, und jeder würde für sich scheitern, wenn der Provider nicht erreichbar ist.
- Mit dem Relay übergibt jeder Sender an `127.0.0.1:2525` und weiß sonst nichts; das Passwort des Providers liegt in OpenBao und wird von einem Prozess zum Sendezeitpunkt gelesen.
- Eine Nachricht, die der Provider gerade nicht annehmen kann, wartet in der Queue des Relays, statt beim Sender verloren zu gehen.

## Der Weg einer Nachricht

1. Ein Sender verbindet sich mit der Einlieferungsadresse. Ein Client außerhalb von `mail.submit.allow` erhält 554, und sonst wird nichts gelesen.
2. MAIL FROM, RCPT TO (höchstens 100 Empfänger), DATA (höchstens `mail.queue.max-size`). STARTTLS und AUTH werden nicht angeboten: Die Einlieferung ist lokal.
3. Das Relay fügt eine Received-Zeile hinzu (und Date und Message-ID, wenn sie fehlen), schreibt die Nachricht und ihren Umschlag in die Queue (zwei 0600-Dateien, synchronisiert, an ihren Platz umbenannt) und antwortet erst dann `250 … queued as <id>`.
4. Der Zustell-Worker wird geweckt; er sieht außerdem alle 30 Sekunden in die Queue.
5. Ein Versuch je Nachricht: je Empfängerdomain (direkt) oder in einer Sitzung (Provider). Jeder Empfänger endet als zugestellt, zurückgestellt (4xx, keine Antwort) oder fehlgeschlagen (5xx, Null-MX, keine solche Domain).
6. Zurückgestellte Empfänger werden standardmäßig nach 1 min, 5 min, 15 min, 30 min, 1 h, 2 h, dann alle 4 h erneut versucht (Einstellung `mail.retry.backoff`), bis `mail.queue.expiry` (standardmäßig 48 h).
7. Eine Nachricht, für die nichts mehr zu versuchen ist, verlässt die Queue: zugestellt oder fehlgeschlagen nach `$AO_DATA/mail/failed`, mit einer Unzustellbarkeitsmeldung an `mail.bounce.to` (der Null-Sender; auf eine Unzustellbarkeitsmeldung folgt nie eine weitere).

## Direkte Zustellung

- Der MX der Empfängerdomain, abgefragt bei `mail.dns.resolver` (sonst /etc/resolv.conf) durch den eigenen DNS-Client des Relays (UDP, TCP bei Abschneidung); kein MX → die eigene Adresse der Domain (impliziter MX); `MX 0 .` → sofort fehlgeschlagen.
- Exchanger in Reihenfolge ihrer Präferenz; der erste, der antwortet, übernimmt den Versuch.
- TLS standardmäßig `opportunistic` (Einstellung `mail.direct.tls`; `set delivery --tls` schreibt einen Wert in die Zustelldatei): STARTTLS, wenn der Exchanger es anbietet, sein Zertifikat ungeprüft (wie bei öffentlichen MX üblich); `required`: STARTTLS mit verifiziertem Zertifikat, sonst wird der Empfänger zurückgestellt.
- Standardmäßig 30 Nachrichten pro Minute je Empfängerdomain (Einstellung `mail.direct.rate-per-domain`; `set delivery --rate-per-domain` schreibt einen Wert in die Zustelldatei): Eine Domain darüber wartet auf die nächste Runde.
- DKIM: Wenn die From-Domain die Domain des Signierers ist (oder darunter liegt), wird die Nachricht mit rsa-sha256, relaxed/relaxed signiert, über die vorhandenen Header aus From, To, Cc, Subject, Date, Message-ID, Reply-To, MIME-Version, Content-Type, Content-Transfer-Encoding, In-Reply-To, References.
- Der DKIM-Schlüssel wird in OpenBao aufbewahrt: `set delivery` erzeugt ihn (standardmäßig RSA 2048, Einstellung `mail.dkim.key-bits`) und speichert ihn über `aoex-safe set secret` unter `<mail.dkim.store>/<domain>/<selector>#private_key` (standardmäßig `safe://bao/kv/ao/mail/dkim`); `--dkim-key-ref` nennt eine andere Referenz.
- Der Selektor ist standardmäßig `ao1` (Einstellung `mail.dkim.selector`), wenn `--dkim-selector` keinen nennt.
- Ist safe nicht verfügbar, kommt der Schlüssel in die Ausweichdatei `$AO_DATA/mail/dkim/<domain>.<selector>.pem` (0600), mit MAIL1014W; `show status` sagt, dass der Schlüssel in einer Datei liegt; ein erneutes `set delivery` verschiebt ihn nach safe und entfernt die Datei.
- Unzustellbarkeit: Ein Empfänger, der fehlschlägt (5xx, Null-MX, keine solche Domain, Ablauf), wird in einer Meldung des Null-Senders an `mail.bounce.to` genannt (Standard `aoops@aomation.de`, das Postfach der Betreiber); auf eine Unzustellbarkeitsmeldung folgt nie eine weitere.

### Direkte Zustellung als Alternative zum Provider

- Der direkte Modus stellt ausgehende Mail selbst zu: MX-Abfrage, STARTTLS, DKIM, Wiederholungen mit Backoff, Unzustellbarkeitsmeldungen — kein Provider beteiligt.
- Der Standardmodus ist der Provider; direkt wird mit `aoex mail set delivery --mode direct --dkim-domain <domain> --dkim-selector <selector>` gewählt.
- Seine Voraussetzungen, genannt von `aoex mail show status` (und als Warnung von `set delivery --mode direct`, MAIL1015W):

| Prüfung | Erfüllt, wenn |
|---|---|
| `outbound-25` | ein Exchanger von `mail.direct.probe-domain` (standardmäßig aomation.de) diesen Knoten auf Port 25 begrüßt (Verbindung, Begrüßung, EHLO, QUIT — nie eine Nachricht) |
| `ptr` | jede Adresse von `mail.smtp.helo` hat `mail.smtp.helo` als Reverse-Namen (vom Hoster gesetzt) |
| `spf` | der SPF-Eintrag der Absenderdomain nennt `a:<helo>` oder jede Adresse des Knotens |

- Bis alle drei erfüllt sind, kann direkt gesendete Mail abgelehnt oder als Spam abgelegt werden: Behalten Sie den Provider.
- Die Port-25-Probe läuft nur auf Anforderung: bei `set delivery --mode direct` und bei `test delivery --probe-port-25 true`; ihr Ergebnis und ihre Zeit werden in `$AO_DATA/mail/probe-25.json` aufbewahrt.
- `show status` prüft nie: Es zeigt das letzte Ergebnis mit seiner Zeit oder „not checked yet“; PTR und SPF sind DNS-Abfragen bei jedem `show status`.

## Zustellung über den Provider

- Ein Smarthost: `--provider mailersend` (smtp.mailersend.net:587, STARTTLS) oder `--provider smtp --host H --port P`.
- STARTTLS oder implizites TLS (`--ssl true`, Port 465), immer mit verifiziertem Zertifikat (die öffentlichen Wurzeln und `mail.tls.ca-file`).
- AUTH PLAIN oder LOGIN, nur über TLS: Eine Anmeldung, die auf einer unverschlüsselten Verbindung angeboten wird, wird nie gesendet (die Nachricht schlägt fehl, im Grund genannt).
- Das Passwort ist nur eine `safe://`-Referenz (`set delivery` lehnt einen Wert ab); es wird bei jedem Versuch über `aoex-safe` aufgelöst, in Speicher gehalten, der danach genullt wird, und nie ausgegeben.
- Die API des Providers (der HTTP-Versand von MailerSend) wird nicht genutzt: SMTP genügt und hält das Relay providerneutral.

## DNS-Einträge einer Absenderdomain

| Eintrag | Name | Wert | Geschrieben von |
|---|---|---|---|
| dkim | `<selector>._domainkey.<domain>` | `v=DKIM1; k=rsa; p=<public key>` | `apply dns` (dnsm) |
| spf | `<domain>` | direkt: `v=spf1 a:<helo> -all`; Provider: sein include | `apply dns`, wenn er fehlt; ein abweichender bleibt einer Person überlassen |
| provider-dkim | der des Providers | der des Providers | von Hand (seine Konsole) |
| dmarc | `_dmarc.<domain>` | `v=DMARC1; p=quarantine; adkim=r; aspf=r` (Richtlinie: Einstellung `mail.dns.dmarc-policy`, standardmäßig quarantine) | `apply dns`, wenn er fehlt |
| ptr | die Adresse des Knotens | `mail.smtp.helo` | von Hand (der Hoster) |

- `show dns` fragt den Resolver, was veröffentlicht ist, und meldet vorhanden, fehlend oder abweichend.
- `apply dns` führt je fehlendem Eintrag `aoex dnsm create record` aus, als Probelauf von dnsm, sofern nicht `--dry-run false`; eine produktive Zone braucht das Vier-Augen-Prinzip von dnsm (`--changes-approval`).

### Wenn AO die Zone nicht schreiben kann

- `apply dns` braucht einen dnsm-Provider für die Zone; ohne einen lehnt dnsm ab (DNSM1002E), und `apply dns` meldet das (MAIL1011W).
- Dann fügt der Administrator der Zone den DKIM-Eintrag von Hand in der Konsole des DNS-Providers hinzu.
- Der Eintrag: Typ `TXT`, Name `<selector>._domainkey.<domain>` (Selektor standardmäßig `ao1`), Wert `v=DKIM1; k=rsa; p=<public key>` als eine Zeile.
- `aoex mail show dns --domain <domain> --output json` gibt den vollen Wert aus; er ist die öffentliche Hälfte des Schlüssels und damit kein Secret.
- Kopieren Sie den Wert aus der Ausgabe des Kommandos oder aus einer Textdatei, nicht von einer gedruckten Seite: Eine Seite bricht die lange Zeile.
- Prüfen: `dig +short TXT <selector>._domainkey.<domain>` zeigt den Wert, und `show dns` meldet `present`.
- Bis der Eintrag veröffentlicht ist, können Empfänger die Signatur nicht prüfen; mit DMARC `p=reject` oder `p=quarantine` auf der Absenderdomain können sie die Mail ablehnen oder in den Spam legen.
- `show status` sieht sich den DKIM-Eintrag nicht an: `direct ready` bedeutet, dass Port 25, PTR und SPF erfüllt sind; `show dns` ist die Prüfung für DKIM.
- Nachdem der Eintrag veröffentlicht ist: `aoex mail test delivery --to <address> --via relay` sendet eine Testmail über das laufende Relay und meldet die Antwort des empfangenden Servers.

## Was nie aufgeschrieben wird

- Das Audit und das Daemon-Log tragen die Nachrichten-Id, die Domains, Zahlen, Ergebnisse und geschwärzte Gründe.
- Ein Grund von einem Server wird vor dem Aufbewahren geschwärzt: Jede Adresse wird zu `…@domain`, jeder Link zu `<link>`.
- Kein lokaler Teil, kein Betreff, kein Inhalt, kein Link, kein Token und kein Passwort gelangt in ein Log, eine Audit-Zeile, eine Statusdatei oder eine Meldung der CLI; `show queue` zeigt Empfänger nach Domain.

## Der Gesundheitsvertrag

| Prüfung | Probe | Sagt |
|---|---|---|
| `process:uptime` | live | der Prozess läuft |
| `queue:writable` | ready | das Queue-Verzeichnis nimmt eine Datei an |
| `submission:ehlo` | ready | der Einlieferungs-Listener beantwortet EHLO |
| `queue:oldest` | dependency | das Alter der ältesten wartenden Nachricht; Warnung ab einer Stunde, fehlgeschlagene Nachrichten aufbewahrt |
| `delivery:provider` | dependency | Provider-Modus: der Smarthost beantwortet seine Begrüßung (optional) |

- Ausgeliefert auf `mail.health.listen` (127.0.0.1:7474) als application/health+json; `show status` liest es.
