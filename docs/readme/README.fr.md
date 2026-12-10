# BlockPost Gateway Post-Quantum

Protection post-quantique

[Toutes les langues](../../README.md)

BlockPost relie des systèmes de confiance par des tunnels chiffrés. La passerelle utilise le même profil de tunnel TCP signé sur QUIC, WSS et TLS/TCP. Le proxy CONNECT local facultatif accepte uniquement les couples hôte-port configurés et tente les transports activés dans l’ordre **QUIC → WSS → TLS/TCP**. Chaque tunnel accepté aboutit au service TCP local autorisé. Les navigateurs qui prennent en charge ML-KEM-1024 et ML-DSA-87 dans TLS et font confiance au certificat reçoivent la page **BlockPost · 403 Forbidden** pour les requêtes sans mise à niveau WebSocket.

Le profil WSS 4.0.0 accepte uniquement `GET /blockpost/v1/tunnel` avec une mise à niveau WebSocket HTTP/1.1 et l’en-tête exact `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. Les autres requêtes reçoivent la page 403 de la marque après la réussite de TLS.

## Installation

**BlockPost Gateway** inclut des modèles systemd pour Linux et nécessite ASP.NET Core Runtime 10 ainsi que SQLite 3.37 ou une version ultérieure avec prise en charge des mutex. [Versions de Gateway et sommes SHA‑256](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases)

**3.4.0 Unified** reprend le profil de tunnel post-quantique de Gateway 1.4.0 et ajoute la rotation automatique des clés de passerelle. Les deux DLL managées des paquets sont obfusquées. Une archive distincte est disponible pour chacune des sept plateformes. [Télécharger 3.4.0 Unified](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases/tag/v3.4.0-unified)

L’utilitaire natif prend en charge les trois transports et le canal interne sur Windows x64 et ARM64, Linux x64 et ARM64 et FreeBSD i386, x64 et ARM64. [Déploiement de Gateway](../DEPLOY.md)

Synchronisez les horloges des deux systèmes via NTP pour vérifier la validité des certificats.

La passerelle chiffre les clés privées avec AES-256-GCM avant de les stocker dans SQLite. La clé de déchiffrement est conservée séparément et transmise au service par systemd sous forme de secret.

## Mode d’apprentissage des passerelles

Gateway 1.4.0 exige TLS 1.3 avec ML-KEM-1024 et ML-DSA-87 sur QUIC, WSS, TCP direct et dans le canal interne. Les passerelles s’authentifient mutuellement avec des certificats ML-DSA-87. L’empreinte SHA‑256 couvre toute l’identité `BPI3`, qui contient la clé publique au format DER SPKI. La reprise de session et le 0‑RTT sont désactivés. Pour migrer, renouvelez les certificats de transport, exécutez `init pq` et inscrivez de nouveau les passerelles.

Les bibliothèques tierces peuvent prendre en charge des algorithmes asymétriques classiques. Le tunnel de BlockPost compilé utilise uniquement ML-KEM-1024 pour l’échange de clés et ML-DSA-87 pour les signatures.

Ouvrez une fenêtre sur les deux passerelles avec `gateway learning enable 2m` et utilisez une route déjà configurée. Fermez la fenêtre avec `gateway learning disable`. Échangez les résultats de `gateway learning fingerprints` par un canal de confiance et comparez-les avec `gateway learning compare peer.json`. Les deux extrémités doivent utiliser le nouveau protocole.

[Quick start](../DEPLOY.md#gateway-learning) · [Protocol](../protocol.md)

## Compiler à partir du code source

Compilez Gateway avec le SDK .NET 10 et `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true`. Utilisez Go 1.27.4 pour compiler l’utilitaire natif. [Déploiement](../DEPLOY.md)

## Licence

Le code original de BlockPost est sous licence MIT. Les composants tiers conservent leurs propres licences. [Licence MIT](../../LICENSE) · [Composants et licences](../THIRD-PARTY.md)
