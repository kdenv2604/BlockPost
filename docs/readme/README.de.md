# BlockPost Gateway Post-Quantum

Postquanten-Schutz

[Alle Sprachen](../../README.md)

BlockPost verbindet vertrauenswürdige Systeme über verschlüsselte Tunnel. BlockPost Gateway verwendet dasselbe signierte TCP-Tunnelprofil für QUIC, WSS und TLS/TCP. Der optionale lokale CONNECT-Proxy akzeptiert nur konfigurierte Host-Port-Paare und probiert die aktivierten Transporte in der Reihenfolge **QUIC → WSS → TLS/TCP**. Jeder angenommene Tunnel führt zum freigegebenen lokalen TCP-Dienst. Browser, die ML-KEM-1024 und ML-DSA-87 in TLS unterstützen und dem Zertifikat vertrauen, erhalten bei Anfragen ohne WebSocket-Upgrade die Seite **BlockPost · 403 Forbidden**.

Das WSS-Profil 4.0.0 akzeptiert nur `GET /blockpost/v1/tunnel` mit einem HTTP/1.1-WebSocket-Upgrade und exakt `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. Andere Anfragen erhalten nach erfolgreichem TLS die gebrandete 403-Seite.

## Installation

**BlockPost Gateway** enthält systemd-Vorlagen für Linux und benötigt ASP.NET Core Runtime 10 sowie SQLite ab 3.37 mit Mutex-Unterstützung. [Gateway-Versionen und SHA‑256 herunterladen](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases)

**3.4.0 Unified** verwendet dasselbe Postquanten-Tunnelprofil wie Gateway 1.4.0 und ergänzt die automatische Rotation der Gateway-Schlüssel. Beide verwalteten DLLs in den Paketen sind obfuskiert. Für jede der sieben Plattformen gibt es ein eigenes Archiv. [3.4.0 Unified herunterladen](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases/tag/v3.4.0-unified)

Das native Hilfsprogramm übernimmt alle drei Transporte und den inneren Kanal unter Windows x64 und ARM64, Linux x64 und ARM64 sowie FreeBSD i386, x64 und ARM64. [Gateway-Installation](../DEPLOY.md)

Synchronisieren Sie die Uhren auf beiden Systemen per NTP, damit der Gateway die Gültigkeitsdauer der Zertifikate prüfen kann.

Der Gateway verschlüsselt private Schlüssel mit AES-256-GCM, bevor er sie in SQLite speichert. systemd stellt dem Dienst den separat verwahrten Schlüssel zur Entschlüsselung als Credential bereit.

## Lernmodus für Gateways

Gateway 1.4.0 verlangt TLS 1.3 mit ML-KEM-1024 und ML-DSA-87 für QUIC, WSS, direktes TCP und den inneren Kanal. Die Gateways authentisieren sich gegenseitig mit ML-DSA-87-Zertifikaten. Der SHA‑256-Fingerabdruck umfasst die vollständige `BPI3`-Identität mit dem öffentlichen Schlüssel im DER-SPKI-Format. Sitzungswiederaufnahme und 0‑RTT sind deaktiviert. Erneuern Sie beim Umstieg die Transportzertifikate, führen Sie `init pq` aus und registrieren Sie die Gateways erneut.

Bibliotheken von Drittanbietern können klassische asymmetrische Algorithmen unterstützen. Der Tunnel im ausgelieferten BlockPost verwendet ausschließlich ML-KEM-1024 für den Schlüsselaustausch und ML-DSA-87 für Signaturen.

Öffnen Sie auf beiden Gateways mit `gateway learning enable 2m` das Lernfenster und verwenden Sie eine vorhandene Route. Schließen Sie das Fenster mit `gateway learning disable`. Tauschen Sie die Ausgabe von `gateway learning fingerprints` über einen vertrauenswürdigen Kanal aus und vergleichen Sie sie mit `gateway learning compare peer.json`. Beide Enden müssen das neue Protokoll verwenden.

[Quick start](../DEPLOY.md#gateway-learning) · [Protocol](../protocol.md)

## Aus dem Quellcode bauen

Erstellen Sie den Gateway mit dem .NET 10 SDK und `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true`. Das Hilfsprogramm wird mit Go 1.27.4 erstellt. [Gateway-Installation](../DEPLOY.md)

## Lizenz

Der eigene Code von BlockPost steht unter der MIT-Lizenz. Für Komponenten von Drittanbietern gelten die jeweiligen Lizenzen. [MIT-Lizenz](../../LICENSE) · [Komponenten und Lizenzen](../THIRD-PARTY.md)
