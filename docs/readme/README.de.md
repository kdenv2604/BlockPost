# BlockPost Gateway Post-Quantum

Postquanten-Schutz

[Alle Sprachen](../../README.md)

BlockPost verbindet vertrauenswürdige Systeme über verschlüsselte Tunnel. BlockPost Gateway verwendet dasselbe signierte TCP-Tunnelprofil für QUIC, WSS und TLS/TCP. Der optionale lokale CONNECT-Proxy akzeptiert nur konfigurierte Host-Port-Paare und probiert die aktivierten Transporte in der Reihenfolge **QUIC → WSS → TLS/TCP**. Jeder angenommene Tunnel führt zum freigegebenen lokalen TCP-Dienst. Nach erfolgreichem Hybrid-TLS erhalten Browseranfragen ohne WebSocket-Upgrade die Seite **BlockPost · 403 Forbidden** im hellen oder dunklen Design, passend zu den Browsereinstellungen.

## Installation

**BlockPost Gateway** enthält systemd-Vorlagen für Linux und benötigt ASP.NET Core Runtime 10 sowie SQLite ab 3.37 mit Mutex-Unterstützung. [Gateway 1.3.0 und SHA‑256 herunterladen](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases)

Das native Hilfsprogramm übernimmt alle drei Transporte und den inneren Kanal unter Windows x64 und ARM64, Linux x64 und ARM64 sowie FreeBSD i386, x64 und ARM64. Für BlockPost Server gibt es eine eigene Anleitung zur Einrichtung aus dem Quellcode. [Gateway-Installation](../DEPLOY.md) · [Server-Einrichtung](../SERVER.md)

Synchronisieren Sie die Uhren auf beiden Systemen per NTP, damit der Gateway die Gültigkeitsdauer der Zertifikate prüfen kann.

Der Gateway verschlüsselt private Schlüssel mit AES-256-GCM, bevor er sie in SQLite speichert. systemd stellt dem Dienst den separat verwahrten Schlüssel zur Entschlüsselung als Credential bereit.

## Lernmodus für Gateways

Gateway 1.3.0 verlangt TLS 1.3 mit X25519MLKEM768 bei QUIC, WSS, direktem TCP und im inneren Kanal. ECDSA P‑384/SHA‑384 und ML‑DSA‑65 weisen den Besitz beider Schlüssel nach. Der ML‑DSA-Nachweis ist an den TLS-Exporter der Sitzung gebunden. Ein SHA‑256-Fingerabdruck umfasst die gesamte öffentliche `BPI2`-Identität. RSA, P‑256, Sitzungswiederaufnahme und 0‑RTT sind deaktiviert. Führen Sie beim Umstieg `init hybrid` aus und registrieren Sie die Gateways erneut.

Öffnen Sie auf beiden Gateways mit `gateway learning enable 2m` das Lernfenster und verwenden Sie eine vorhandene Route. Schließen Sie das Fenster mit `gateway learning disable`. Tauschen Sie die Ausgabe von `gateway learning fingerprints` über einen vertrauenswürdigen Kanal aus und vergleichen Sie sie mit `gateway learning compare peer.json`. Beide Enden müssen das neue Protokoll verwenden.

[Quick start](../DEPLOY.md#gateway-learning) · [Protocol](../protocol.md)

## Aus dem Quellcode bauen

Erstellen Sie den Gateway mit dem .NET 10 SDK und `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true`. Das Hilfsprogramm wird mit Go 1.26.4 erstellt. [Gateway-Installation](../DEPLOY.md)

## Lizenz

Der eigene Code von BlockPost steht unter der MIT-Lizenz. Für Komponenten von Drittanbietern gelten die jeweiligen Lizenzen. [MIT-Lizenz](../../LICENSE) · [Komponenten und Lizenzen](../THIRD-PARTY.md)
