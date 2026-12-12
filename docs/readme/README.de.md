# BlockPost Quantum-Safe Gateway

Postquanten-Schutz

[Alle Sprachen](../../README.md#languages)

BlockPost ist ein Open-Source-Gateway, das bestehende TCP-Dienste schnell über verschlüsselte Tunnel zwischen vertrauenswürdigen Systemen verbindet. Der optionale lokale CONNECT-Proxy akzeptiert konfigurierte Host-Port-Paare. Alle drei Transporte leiten Anwendungsdaten als TCP-Bytestrom an einen freigegebenen Dienst weiter. Der Gateway versucht aktivierte Transporte in der Reihenfolge **QUIC → WSS → TLS/TCP** und wechselt nur bei Nichterreichbarkeit. Fehler bei TLS, Identitäts- oder Routenprüfung beenden den Verbindungsversuch.

## Protokoll 4.0.0

Das Profil 4.0.0 ist bewusst **doppelt hybrid**: Der Schlüsselaustausch kombiniert ML-KEM-1024 mit ephemeralem P-384-ECDHE über `SecP384r1MLKEM1024`; zur Peer-Authentisierung sind sowohl ML-DSA-87 in gegenseitigem TLS als auch ein separater, sitzungsgebundener ECDSA-P-384-Nachweis erforderlich. Äußere und innere Verbindungen verwenden TLS 1.3 und ausschließlich `TLS_AES_256_GCM_SHA384`. Jeder Handshake leitet neue Verkehrsschlüssel ab. Sitzungswiederaufnahme, Tickets und 0-RTT sind deaktiviert. Das Profil weist RSA, P-256 und frühere Protokollversionen zurück.

QUIC und direktes TLS/TCP verwenden außen ALPN `blockpost-inner-stream/3`. WSS verwendet ALPN `http/1.1` und akzeptiert `GET /blockpost/v1/tunnel` mit einem HTTP/1.1-WebSocket-Upgrade und exakt `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. Andere Anfragen erhalten nach erfolgreichem TLS die Seite **BlockPost · 403 Forbidden**. Der innere ALPN lautet für alle Transporte `blockpost-inner/4`.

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

[Version 4.0.0](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/releases/tag/v4.0.0) bietet Pakete für Windows, Linux und macOS auf x64 und ARM64 sowie für FreeBSD i386, x64 und ARM64. [Installation unter FreeBSD](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/be489269f66d23578f99d2e29ff52b0389d279b3/docs/FREEBSD.md). Der Gateway benötigt .NET und ASP.NET Core Runtime 10.0.16 oder neuer, SQLite 3.54.1 oder neuer mit Mutex-Unterstützung und das native Hilfsprogramm für die jeweilige Architektur.

Ermitteln Sie unter FreeBSD die Architektur mit `uname -m` (`i386` → `i386`, `amd64` → `x64`, `arm64` → `arm64`) und verwenden Sie das passende Paket mit dem Installationsskript (`install-freebsd.sh`). Behalten Sie unter ARM64 die Systemeinstellung für den TCP-Sendepuffer bei. Im Test unter FreeBSD 15.1 ARM64 betrug sie 49.032 Byte. [.NET- und ASP.NET-Core-Laufzeiten 10.0.16](https://github.com/kdenv2604/runtime/releases/tag/freebsd-v10.0.16)

Erstellen Sie den Gateway mit dem .NET SDK 10.0.405 oder neuer und `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true`. Das native Hilfsprogramm bindet die festgelegte Version OpenSSL 4.1.1 statisch ein. Der Gateway speichert private Schlüssel in mit AES-256-GCM verschlüsselten SQLite-Einträgen. Der Schlüssel zur Entschlüsselung bleibt separat. [Natives Hilfsprogramm kompilieren](../../tools/blockpost-tls/OPENSSL-SOURCE.md)

[Installation](../DEPLOY.md) · [Bis zu 64 gleichzeitige Tunnel konfigurieren](../DEPLOY.md#gateway-capacity)

## Lizenz

Der eigene Code von BlockPost steht unter der MIT-Lizenz. Für Komponenten von Drittanbietern gelten die jeweiligen Lizenzen. [MIT-Lizenz](../../LICENSE) · [Komponenten und Lizenzen](../THIRD-PARTY.md)
