# BlockPost Gateway Post-Quantum

Protection post-quantique

[Toutes les langues](../../README.md)

BlockPost relie des systèmes de confiance par des tunnels chiffrés. La passerelle utilise le même profil de tunnel TCP signé sur QUIC, WSS et TLS/TCP. Le proxy CONNECT local facultatif accepte uniquement les couples hôte-port configurés et tente les transports activés dans l’ordre **QUIC → WSS → TLS/TCP**. Chaque tunnel accepté aboutit au service TCP local autorisé. Après une négociation TLS hybride, les requêtes sans mise à niveau WebSocket reçoivent la page **BlockPost · 403 Forbidden**, qui suit le thème clair ou sombre du navigateur.

## Installation

**BlockPost Gateway** inclut des modèles systemd pour Linux et nécessite ASP.NET Core Runtime 10 ainsi que SQLite 3.37 ou une version ultérieure avec prise en charge des mutex. [Télécharger Gateway 1.3.0 et sa somme SHA‑256](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases)

L’utilitaire natif prend en charge les trois transports et le canal interne sur Windows x64 et ARM64, Linux x64 et ARM64 et FreeBSD i386, x64 et ARM64. BlockPost Server dispose d’un guide distinct pour la compilation depuis les sources. [Déploiement de Gateway](../DEPLOY.md) · [Configuration de Server](../SERVER.md)

Synchronisez les horloges des deux systèmes via NTP pour vérifier la validité des certificats.

La passerelle chiffre les clés privées avec AES-256-GCM avant de les stocker dans SQLite. La clé de déchiffrement est conservée séparément et transmise au service par systemd sous forme de secret.

## Mode d’apprentissage des passerelles

Gateway 1.3.0 exige TLS 1.3 avec X25519MLKEM768 sur QUIC, WSS, TCP direct et dans le canal interne. ECDSA P‑384/SHA‑384 et ML‑DSA‑65 prouvent la possession des deux clés. La preuve ML‑DSA est liée à l’exportateur TLS de cette session. Une empreinte SHA‑256 couvre l’identité publique `BPI2` complète. RSA, P‑256, la reprise de session et le 0‑RTT sont désactivés. Pour migrer, exécutez `init hybrid` puis inscrivez de nouveau les passerelles.

Ouvrez une fenêtre sur les deux passerelles avec `gateway learning enable 2m` et utilisez une route déjà configurée. Fermez la fenêtre avec `gateway learning disable`. Échangez les résultats de `gateway learning fingerprints` par un canal de confiance et comparez-les avec `gateway learning compare peer.json`. Les deux extrémités doivent utiliser le nouveau protocole.

[Quick start](../DEPLOY.md#gateway-learning) · [Protocol](../protocol.md)

## Compiler à partir du code source

Compilez Gateway avec le SDK .NET 10 et `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true`. Utilisez Go 1.26.4 pour compiler l’utilitaire natif. [Déploiement](../DEPLOY.md)

## Licence

Le code original de BlockPost est sous licence MIT. Les composants tiers conservent leurs propres licences. [Licence MIT](../../LICENSE) · [Composants et licences](../THIRD-PARTY.md)
