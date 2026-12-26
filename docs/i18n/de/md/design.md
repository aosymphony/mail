---
kind: explanation
topic: design
translated_from: {source: md/design.md, sha256: 8c335a8d9a19d76b345d0bb2a39c8cb6f83c8034138f3f85f38815832b8fed43, lang: de}
---

# Das lokale Mail-Relay

*Warum AO ein eigenes Relay hat, wie eine Nachricht hindurchläuft und was es nie aufschreibt.*

## Warum ein Relay

- Viele Teile von AO senden Mail: die Realm-Mail von Keycloak (Passwort-Rücksetzungen, Verifizierung), der Mail-Kanal des Benachrichtigers, die Berichte der Familien.
- Ohne Relay bräuchte jeder davon Host, Port, Benutzer und Passwort des Providers, und jeder würde für sich scheitern, wenn der Provider nicht erreichbar ist.
- Mit dem Relay übergibt jeder Sender an `127.0.0.1:2525` und weiß sonst nichts; das Passwort des Providers liegt im Secret-Speicher des Bestands, benannt durch eine `safe://`-Referenz, und wird von einem Prozess zum Sendezeitpunkt gelesen.
- Eine Nachricht, die der Provider gerade nicht annehmen kann, wartet in der Queue des Relays, statt beim Sender verloren zu gehen.

## Der Weg einer Nachricht

1. Ein Sender verbindet sich mit der Einlieferungsadresse. Ein Client außerhalb von `mail.submit.allow` erhält 554, und sonst wird nichts gelesen.
2. MAIL FROM, RCPT TO (höchstens 100 Empfänger), DATA (höchstens `mail.queue.max-size`). STARTTLS und AUTH werden nicht angeboten: Die Einlieferung ist lokal.
   Der Listener bietet SMTPUTF8 an (eine UTF-8-Adresse mit `MAIL FROM … SMTPUTF8`; eine Unicode-Domain wird in ihrer ASCII-Form gehalten), DSN (RET, ENVID, NOTIFY, ORCPT) und, für einen Client auf dem Loopback, REQUIRETLS.
3. Das Relay fügt eine Received-Zeile hinzu (und Date und Message-ID, wenn sie fehlen), schreibt die Nachricht und ihren Umschlag in die Queue (zwei 0600-Dateien, synchronisiert, an ihren Platz umbenannt) und antwortet erst dann `250 … queued as <id>`.
4. Der Zustell-Worker wird geweckt; er sieht außerdem alle 30 Sekunden in die Queue.
5. Ein Versuch je Nachricht: die Empfänger nach ihrem Weg gruppiert (eine Route ihrer Domain, sonst der Modus); je Empfängerdomain (direkt) oder in einer Sitzung je Smarthost-Reihenfolge (Provider). Jeder Empfänger endet als zugestellt, zurückgestellt (4xx, keine Antwort) oder fehlgeschlagen (5xx, Null-MX, keine solche Domain).
6. Zurückgestellte Empfänger werden standardmäßig nach 1 min, 5 min, 15 min, 30 min, 1 h, 2 h, dann alle 4 h erneut versucht (Einstellung `mail.retry.backoff`), bis `mail.queue.expiry` (standardmäßig 48 h).
7. Eine Nachricht, für die nichts mehr zu versuchen ist, verlässt die Queue: zugestellt oder fehlgeschlagen nach `$AO_DATA/mail/failed`, mit einer Unzustellbarkeitsmeldung an `mail.bounce.to` (der Null-Sender; auf eine Unzustellbarkeitsmeldung folgt nie eine weitere).
8. Der Sender erhält seine Zustellstatus-Benachrichtigung (RFC 3464, vom Null-Sender): `failed` je abgewiesenem oder abgelaufenem Empfänger, einmal `delayed` nach `mail.dsn.delay-after`, `relayed` bei NOTIFY=SUCCESS, wenn die nächste Station kein DSN anbietet; bei NOTIFY=NEVER keine; bei `mail.dsn.to-sender off` keine.

## Direkte Zustellung

- Der MX der Empfängerdomain, abgefragt bei `mail.dns.resolver` (sonst /etc/resolv.conf) durch den eigenen DNS-Client des Relays (UDP, TCP bei Abschneidung); kein MX → die eigene Adresse der Domain (impliziter MX); `MX 0 .` → sofort fehlgeschlagen.
- Exchanger in Reihenfolge ihrer Präferenz; der erste, der antwortet, übernimmt den Versuch.
- TLS standardmäßig `opportunistic` (Einstellung `mail.direct.tls`; `set delivery --tls` schreibt einen Wert in die Zustelldatei): STARTTLS, wenn der Exchanger es anbietet, sein Zertifikat ungeprüft (wie bei öffentlichen MX üblich); `required`: STARTTLS mit verifiziertem Zertifikat, sonst wird der Empfänger zurückgestellt.
- Standardmäßig 30 Nachrichten pro Minute je Empfängerdomain (Einstellung `mail.direct.rate-per-domain`; `set delivery --rate-per-domain` schreibt einen Wert in die Zustelldatei): Eine Domain darüber wartet auf die nächste Runde.
- Drosselung: Eine 421 oder eine 4xx, die eine Rate oder „too many“ nennt, pausiert die Domain für `mail.shaping.pause` (300 s), verdoppelt bis zu einer Stunde, solange es anhält; zu einer pausierten Domain wird keine Verbindung aufgebaut. Der Worker hält jeweils eine Sitzung.
- MTA-STS (Einstellung `mail.mta-sts.enabled`): die Richtlinie von `_mta-sts.<domain>`, von `https://mta-sts.<domain>/.well-known/mta-sts.txt` mit verifiziertem Zertifikat geholt und für ihr max_age zwischengespeichert; `enforce` = nur Exchanger, die auf ihre `mx`-Muster passen, STARTTLS mit einem für den Namen des Exchangers verifizierten Zertifikat, sonst wartet die Mail; `testing` = verifiziert versucht, ein Fehlschlag gemeldet und die Mail zugestellt wie ohne Richtlinie.
- DANE (Einstellung `mail.dane.enabled`): Wenn der Resolver sagt, dass die MX-Antwort und die TLSA-Einträge des Exchangers validiert sind (das AD-Bit – `mail.dns.resolver` muss ein validierender Resolver sein, dem der Knoten vertraut), STARTTLS mit einem Zertifikat, das zu einem DANE-EE- oder DANE-TA-Eintrag passt, sonst wird nichts gesendet; DANE kommt vor MTA-STS.
- `TLS-Required: No` in einer Nachricht schaltet MTA-STS und DANE für sie ab; REQUIRETLS (vom Loopback) verlangt einen Exchanger, der durch DANE oder MTA-STS enforce authentifiziert ist und REQUIRETLS anbietet, sonst schlägt die Nachricht fehl (5.7.30).
- TLS-RPT (Einstellung `mail.tlsrpt.enabled`): Das Ergebnis jeder verifizierten Sitzung wird je Tag und Empfängerdomain gezählt; nach dem Tag erhalten die Domains, die `_smtp._tls` veröffentlichen, ihren Bericht nach RFC 8460: eine Mail über das Relay an eine `mailto:`-Adresse, ein HTTPS-POST (`application/tlsrpt+gzip`, verifiziertes Zertifikat) an eine `https:`-Adresse.
- Die Parameter SMTPUTF8 und DSN werden weitergegeben, wenn der Exchanger sie anbietet; eine UTF-8-Adresse an einen ohne SMTPUTF8 schlägt fehl (5.6.7).
- DKIM: Wenn die From-Domain die Domain des Signierers ist (oder darunter liegt), wird die Nachricht mit rsa-sha256 signiert – und daneben mit ed25519-sha256, wenn ein Ed25519-Selektor gesetzt ist (RFC 8463) –, relaxed/relaxed, über die vorhandenen Header aus From, To, Cc, Subject, Date, Message-ID, Reply-To, MIME-Version, Content-Type, Content-Transfer-Encoding, In-Reply-To, References.
- Der Platz des DKIM-Schlüssels ist OpenBao, über safe: `set delivery` erzeugt ihn (standardmäßig RSA 2048, Einstellung `mail.dkim.key-bits`) und speichert ihn über `aoex-safe set secret` unter `<mail.dkim.store>/<domain>/<selector>#private_key` (standardmäßig `safe://bao/kv/ao/mail/dkim`); `--dkim-key-ref` nennt eine andere Referenz.
- Der Selektor ist standardmäßig `ao1` (Einstellung `mail.dkim.selector`), wenn `--dkim-selector` keinen nennt.
- Ist safe nicht verfügbar oder sein Speicher nicht in Betrieb (OpenBao ist auf den eigenen Knoten von AO installiert, aber nicht initialisiert), kommt der Schlüssel in die Ausweichdatei `$AO_DATA/mail/dkim/<domain>.<selector>.pem` (0600), mit MAIL1014W; `show status` sagt, dass der Schlüssel in einer Datei liegt; ein erneutes `set delivery` verschiebt ihn nach safe und entfernt die Datei.
- Schlüsselwechsel (`aoex mail rotate key`): Der Eintrag des neuen Schlüssels wird zuerst veröffentlicht, der alte Schlüssel signiert bis zum Umschaltzeitpunkt, sein Eintrag bleibt für die Überlappung, dann entfernt ihn `apply dns`.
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

- Der Smarthost: `--provider mailersend` (smtp.mailersend.net:587, STARTTLS) oder `--provider smtp --host H --port P`; weitere Smarthosts danach (`create smarthost`) werden der Reihe nach versucht, wenn einer nicht antwortet oder für die ganze Nachricht mit 4xx antwortet; `--fallback-direct true` stellt nach ihnen direkt zu; die eigene `rate_per_minute` eines Smarthosts hält den Rest zurück.
- Routen (`set route`): Eine Empfängerdomain, oder jede Domain unter einer, geht direkt oder über ihren eigenen Smarthost, gleich welcher Modus gilt.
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
| dkim-ed25519 | `<ed25519 selector>._domainkey.<domain>` | `v=DKIM1; k=ed25519; p=<raw public key>` | `apply dns` (dnsm) |
| dkim-old · dkim-retired | der des abgelösten Selektors | sein alter Wert | für die Überlappung behalten, dann von `apply dns` entfernt (`aoex dnsm delete record`) |
| dmarc | `_dmarc.<domain>` | `v=DMARC1; p=quarantine; adkim=r; aspf=r` (Richtlinie: Einstellung `mail.dns.dmarc-policy`, standardmäßig quarantine), `; rua=mailto:<mail.dns.dmarc-rua>`, wenn gesetzt | `apply dns`, wenn er fehlt |
| tlsrpt | `_smtp._tls.<domain>` | `v=TLSRPTv1; rua=mailto:<mail.dns.tlsrpt-rua>` | `apply dns`, wenn die Einstellung ein Postfach nennt; sonst von Hand |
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
- Daneben auf demselben Listener: `GET /metrics`, die Metriken der Zustellung im Textformat von Prometheus (`aoex mail show metrics`; obsv und moni lesen sie ab).

## Der aufgezeichnete Live-Lauf

- `scripts/live/record-live-run.sh` sendet auf einem Knoten eine Testmail über den Provider (und mit `--direct` eine direkt) und bewahrt die Aufzeichnung in `$AO_DATA/mail/live-runs/` auf.
- Es sendet echte Mail: Es läuft nur mit `MAIL_LIVE_GO=yes` und einem Postfach, das die Betreiber lesen (`MAIL_LIVE_TO`); die Zustelldatei wird danach zurückgelegt.
- Dieses Repository enthält keine solche Aufzeichnung: Das Relay ist nur gegen Ersatz nachgewiesen – ein SMTP-Server, ein Nameserver und eine ClouDNS-API (`specs/test/cli/fixtures/standins/`), in den Szenarien `provider-smarthost`, `direct-dkim`, `dns-through-dnsm`, `queue-retry-drop`, `routes-failover-metrics` und `dkim-rotate-dsn`.

## Was nicht gebaut ist

- Die Queue eines Knotens wartet auf ihren Knoten: keine Übergabe an einen anderen (ein Entwurf auf dem Raft-Substrat).
- DMARC-Sammelberichte werden nicht empfangen: Das Relay empfängt keine Mail; `mail.dns.dmarc-rua` nennt nur das Postfach im Eintrag.
- Einlieferung von außerhalb des Knotennetzes (587 mit AUTH über TLS): Die Einlieferung bleibt auf dem Loopback und im Knotennetz.
