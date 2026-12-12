# BlockPost Quantum-Safe Gateway

Postquanten-Schutz

[Alle Sprachen](../../README.md#languages)

BlockPost ist ein Open-Source-Gateway, das bestehende TCP-Dienste schnell über verschlüsselte Tunnel zwischen vertrauenswürdigen Systemen verbindet. Der optionale lokale CONNECT-Proxy akzeptiert konfigurierte Host-Port-Paare. Alle drei Transporte leiten Anwendungsdaten als TCP-Bytestrom an einen freigegebenen Dienst weiter. Der Gateway versucht aktivierte Transporte in der Reihenfolge **QUIC → WSS → TLS/TCP** und wechselt nur bei Nichterreichbarkeit. Fehler bei TLS, Identitäts- oder Routenprüfung beenden den Verbindungsversuch.

## Protokoll 4.0.0

Das Profil 4.0.0 ist bewusst **doppelt hybrid**: Der Schlüsselaustausch kombiniert ML-KEM-1024 mit ephemeralem P-384-ECDHE über `SecP384r1MLKEM1024`; zur Peer-Authentisierung sind sowohl ML-DSA-87 in gegenseitigem TLS als auch ein separater, sitzungsgebundener ECDSA-P-384-Nachweis erforderlich. Äußere und innere Verbindungen verwenden TLS 1.3 und ausschließlich `TLS_AES_256_GCM_SHA384`. Jeder Handshake leitet neue Verkehrsschlüssel ab. Sitzungswiederaufnahme, Tickets und 0-RTT sind deaktiviert. Das Profil weist RSA, P-256 und frühere Protokollversionen zurück.

| Verbindungsabschnitt | ALPN |
| --- | --- |
| Äußeres QUIC und direktes TLS/TCP | `blockpost-inner-stream/3` |
| Äußeres WSS | `http/1.1` |
| Inneres TLS für alle Transporte | `blockpost-inner/4` |

WSS akzeptiert nur `GET /blockpost/v1/tunnel` mit einem HTTP/1.1-WebSocket-Upgrade und exakt dem Header `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. Andere Anfragen erhalten nach erfolgreichem TLS-Handshake die Seite **BlockPost · 403 Forbidden**.

Die Identität `BPI4` umfasst einen ML-DSA-87-Schlüssel für die gegenseitige TLS-Authentisierung und einen separaten ECDSA-P-384-Schlüssel für einen an die Sitzung gebundenen Nachweis. Für die Schlüsselrotation können Gegenstellen die SLH-DSA-SHAKE-256s-Stammidentität `BPR1` hinterlegen. Ihre Signatur bindet die aktuelle `BPI4` zeitlich begrenzt an die Stammidentität. Der vollständige Fingerabdruck `SHA384:` umfasst alle Bytes der Identität. Bibliotheken von Drittanbietern können weitere Algorithmen unterstützen. Der Gateway erzwingt dieses Profil für Handshake und Identitätsprüfung. [Protokoll](../protocol.md)

Eingehende und ausgehende Verbindungen verwenden getrennte Identitäten und Stammschlüssel. Hinterlegung, Rotation und Widerruf gelten für die Identität der jeweiligen Richtung.

## Gateways einlernen

Aktivieren Sie `allowLearning` für die vorgesehene ausgehende Route. Die Funktion `gateway` ist in der Installationsanleitung beschrieben.

1. Öffnen Sie auf beiden Gateways mit `gateway learning enable 2m --from <IP|CIDR>` ein Lernfenster für die erwartete Adresse oder das Netz der Gegenstelle.
2. Senden Sie eine Anfrage über die vorhandene Route. Die erste Anfrage erfasst die Gegenstelle als Kandidaten unter `gateway learning pending`. Schließen Sie beide Fenster mit `gateway learning disable`.
3. Tauschen Sie die Berichte von `gateway learning fingerprints` über einen vertrauenswürdigen Kanal aus. Prüfen Sie vollständige SHA-384-Fingerabdrücke und Routen mit `gateway learning compare peer.json`.
4. Bestätigen Sie den geprüften Fingerabdruck auf beiden Seiten mit `gateway learning approve SHA384:...` und wiederholen Sie die Anfrage.

Aktualisieren Sie beim Wechsel zu 4.0.0 beide Gegenstellen, stellen Sie die Transportzertifikate neu aus, führen Sie `gateway init pq` aus und hinterlegen Sie die geprüften Identitäten erneut. [Schnellstart](../DEPLOY.md#gateway-learning) · [Umstieg](../DEPLOY.md#gateway-migration)

## Kompilieren und installieren

Wählen Sie unter [Version 4.0.0](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/releases/tag/v4.0.0) das signierte Archiv für Ihr Betriebssystem und Ihre Architektur. Prüfen Sie vor dem Entpacken beide Signaturen von `SHA384SUMS` (ML-DSA-87 und SLH-DSA-SHAKE-256s) mit den vertrauenswürdigen Release-Schlüsseln und anschließend die SHA-384-Prüfsumme des Archivs.

Das Gateway benötigt die Laufzeiten für .NET und ASP.NET Core ab Version 10.0.16 sowie SQLite ab Version 3.54.1 mit Mutex-Unterstützung. Das Archiv enthält das native Hilfsprogramm `BlockPost.Quic` für die jeweilige Architektur.

- **Windows x64/ARM64.** Installieren Sie beide Laufzeiten und SQLite separat. [Installation](../WINDOWS.md)
- **Linux x64/ARM64.** Erfordert glibc ab Version 2.34. Installieren Sie vor `sudo sh install.sh 4.0.0` beide Laufzeiten, SQLite, systemd und OpenSSL ab Version 3.5. Führen Sie das Skript aus einer vertrauenswürdigen Arbeitskopie aus. [Installation](../DEPLOY.md)
- **macOS.** Installieren Sie beide Laufzeiten und SQLite separat. Die korrigierten Archive von 4.0.0 unterstützen macOS 15 und neuer. Verwenden Sie x64 auf Intel-Macs und ARM64 auf Apple Silicon. [Installation](../MACOS.md)
- **FreeBSD.** Verwenden Sie das Installationsskript aus einer vertrauenswürdigen Arbeitskopie der Version (FreeBSD 14.5 i386 oder 15.1 x64/ARM64). Es prüft das Archiv, lädt die verifizierten Laufzeiten 10.0.16 herunter und installiert das mitgelieferte SQLite 3.55.0. Behalten Sie auf ARM64 die systemseitige Größe des TCP-Sendepuffers bei. [Installation](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/366ddc1f9d1f34e24192d36b39a933f5b31a4312/docs/FREEBSD.md)

Die [Docker-Compose-Demo](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/13b5177bf7dd34804c9f4bd33c2f5a4bb88c5f27/demo/README.md) prüft zwei Test-Gateways automatisch und lokal. Vergleichen und bestätigen Sie beim ersten Verbinden produktiver Gateways deren Fingerabdrücke wie oben beschrieben über einen vertrauenswürdigen Kanal.

Erstellen Sie den Gateway mit dem .NET SDK 10.0.405 oder neuer und `dotnet publish src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true -p:Version=4.0.0 -o ./app`. Das native Hilfsprogramm bindet die festgelegte Version OpenSSL 4.1.1 statisch ein. Der Gateway speichert private Schlüssel in mit AES-256-GCM verschlüsselten SQLite-Einträgen. Der Schlüssel zur Entschlüsselung bleibt separat. [Natives Hilfsprogramm kompilieren](../../tools/blockpost-tls/OPENSSL-SOURCE.md)

[Installation](../DEPLOY.md) · [Bis zu 64 gleichzeitige Tunnel konfigurieren](../DEPLOY.md#gateway-capacity)

## Lizenz

Der eigene Code von BlockPost steht unter der MIT-Lizenz. Für Komponenten von Drittanbietern gelten die jeweiligen Lizenzen. [MIT-Lizenz](../../LICENSE) · [Komponenten und Lizenzen](../THIRD-PARTY.md)
