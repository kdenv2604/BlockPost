# BlockPost

[Alle Sprachen](../../README.md)

BlockPost verbindet vertrauenswürdige Systeme über verschlüsselte Tunnel. BlockPost Gateway verwendet dasselbe signierte TCP-Tunnelprofil für QUIC, WSS und TLS/TCP. Der optionale lokale CONNECT-Proxy akzeptiert nur konfigurierte Host-Port-Paare und probiert die aktivierten Transporte in der Reihenfolge **QUIC → WSS → TLS/TCP**. Jeder angenommene Tunnel führt zum freigegebenen lokalen TCP-Dienst. Browseranfragen erhalten die Seite **BlockPost · 403 Forbidden** im hellen oder dunklen Design, passend zu den Browsereinstellungen.

## Installation

**BlockPost Gateway** enthält nginx- und systemd-Vorlagen für Linux und benötigt ASP.NET Core Runtime 10 sowie SQLite ab 3.37 mit Mutex-Unterstützung. [Gateway 1.2.5 und SHA‑256 herunterladen](https://github.com/kdenv2604/BlockPost/releases/tag/v1.2.5)

Die Ende-zu-Ende-Tests für Gateway liefen unter Linux. Das QUIC-Hilfsprogramm wurde für FreeBSD i386 cross-kompiliert. Die Gateway-Anleitung beschreibt CONNECT und direkte Transporte. Für **BlockPost Server** mit lokaler Administration und weiteren Austauschverfahren steht eine eigene Einrichtungsanleitung für den Build aus dem Quellcode bereit. [Gateway-Installation](../DEPLOY.md) · [Server-Einrichtung](../SERVER.md)

Synchronisieren Sie die Uhren auf beiden Systemen per NTP. Für Zeitstempel von Clients, deren Uhr vorgeht, empfehlen wir eine Toleranz von **60 Sekunden**. Der Gateway prüft die signierte Gültigkeitsfrist separat und verwirft abgelaufene Anfragen.

Der Gateway verschlüsselt private Schlüssel mit AES-256-GCM, bevor er sie in SQLite speichert. systemd stellt dem Dienst den separat verwahrten Schlüssel zur Entschlüsselung als Credential bereit.

## Lernmodus für Gateways

Der Lernmodus ist standardmäßig deaktiviert. Richten Sie bei Bedarf den Unix-Socket `BLOCKPOST_LEARNING_SOCKET=/run/blockpost-gateway/learning.sock` für einen separaten HTTPS-Zugang ein. Dieser Zugang akzeptiert nur TLS-Clientzertifikate, die von der vertrauenswürdigen Zertifizierungsstelle der Partner-Gateways ausgestellt wurden. Der WSS-Zugang für reguläre Tunnel bleibt getrennt.

Definieren Sie zuerst die Shell-Funktion `gateway`. Sie führt die Befehle mit dem Dienstkonto, der Dienstkonfiguration und dem Schlüssel des Schlüsselspeichers aus. [Shell-Funktion und HTTPS-Zugang einrichten](../DEPLOY.md#gateway-learning)

1. Öffnen Sie auf jedem empfangenden Gateway beispielsweise ein zweistündiges Fenster mit `gateway learning enable 2h`. Prüfen Sie den Ablaufzeitpunkt mit `gateway learning status`.
2. Registrieren Sie das sendende Gateway mit `gateway learning introduce /etc/blockpost-gateway/peer.json`. Wiederholen Sie den Vorgang in Gegenrichtung, wenn beide Gateways Verbindungen annehmen sollen.
3. Schließen Sie das Fenster bei Bedarf vorzeitig mit `gateway learning disable`. Bereits registrierte Gateways behalten den Zugriff auf die fest konfigurierte lokale TCP-Route.

## Aus dem Quellcode bauen

Für den Build benötigen Sie das .NET 10 SDK. Unter Windows muss zusätzlich Go 1.26.4 im `PATH` liegen. Führen Sie `dotnet build BlockPost.slnx -c Release` aus.

## Lizenz

Der eigene Code von BlockPost steht unter der MIT-Lizenz. Für Komponenten von Drittanbietern gelten die jeweiligen Lizenzen. [MIT-Lizenz](../../LICENSE) · [Komponenten und Lizenzen](../THIRD-PARTY.md)
