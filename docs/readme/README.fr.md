# BlockPost

[Toutes les langues](../../README.md)

BlockPost relie des systèmes de confiance par des tunnels chiffrés. La passerelle utilise le même profil de tunnel TCP signé sur QUIC, WSS et TLS/TCP. Le proxy CONNECT local facultatif accepte uniquement les couples hôte-port configurés et tente les transports activés dans l’ordre **QUIC → WSS → TLS/TCP**. Chaque tunnel accepté aboutit au service TCP local autorisé. Les requêtes d’un navigateur reçoivent la page **BlockPost · 403 Forbidden**, qui suit le thème clair ou sombre du navigateur.

## Installation

**BlockPost Gateway** inclut des modèles nginx et systemd pour Linux et nécessite ASP.NET Core Runtime 10 ainsi que SQLite 3.37 ou une version ultérieure avec prise en charge des mutex. [Télécharger Gateway 1.3.0 et sa somme SHA‑256](https://github.com/kdenv2604/BlockPost/releases)

Les tests de bout en bout de Gateway ont été réalisés sous Linux. L’utilitaire QUIC a été compilé de façon croisée pour FreeBSD i386. Le guide de déploiement détaille CONNECT et les transports directs. **BlockPost Server** fournit une administration locale et des modes d’échange supplémentaires. Son guide couvre la configuration à partir des sources. [Déploiement de Gateway](../DEPLOY.md) · [Configuration de Server](../SERVER.md)

Synchronisez les horloges des deux systèmes via NTP. La tolérance recommandée est de **60 secondes** pour les horodatages des clients dont l’horloge est en avance. La passerelle vérifie séparément le délai de validité signé et rejette les requêtes expirées.

La passerelle chiffre les clés privées avec AES-256-GCM avant de les stocker dans SQLite. La clé de déchiffrement est conservée séparément et transmise au service par systemd sous forme de secret.

## Mode d’apprentissage des passerelles

Gateway 1.3.0 utilise TLS 1.3 mutuel sur QUIC, WSS et TLS/TCP. ECDSA P-256 confirme l’identité des deux passerelles. Un échange ECDHE frais fournit le secret des clés de trafic. Le canal protégé désactive RSA, la reprise de session et le 0-RTT.

Ouvrez une fenêtre sur les deux passerelles avec `gateway learning enable 2m` et utilisez une route déjà configurée. Fermez la fenêtre avec `gateway learning disable`. Échangez les résultats de `gateway learning fingerprints` par un canal de confiance et comparez-les avec `gateway learning compare peer.json`. Les deux extrémités doivent utiliser le nouveau protocole.

[Quick start](../DEPLOY.md#gateway-learning) · [Protocol](../protocol.md)

## Compiler à partir du code source

Utilisez le SDK .NET 10 et exécutez `dotnet build BlockPost.slnx -c Release`. Sous Windows, Go 1.26.4 doit également être accessible dans le `PATH`.

## Licence

Le code original de BlockPost est sous licence MIT. Les composants tiers conservent leurs propres licences. [Licence MIT](../../LICENSE) · [Composants et licences](../THIRD-PARTY.md)
