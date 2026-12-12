# BlockPost Quantum-Safe Gateway

Protection post-quantique

[Toutes les langues](../../README.md#languages)

BlockPost est une passerelle open source qui permet de placer rapidement des services TCP existants derrière des tunnels chiffrés entre systèmes de confiance. Le proxy CONNECT local facultatif accepte les couples hôte-port configurés. Les trois transports acheminent les données applicatives sous forme de flux TCP jusqu’au service autorisé. La passerelle essaie les transports activés dans l’ordre **QUIC → WSS → TLS/TCP** et ne passe au suivant qu’en cas d’indisponibilité. Un échec de la vérification TLS, de l’identité ou de la route met fin à la tentative.

## Protocole 4.0.0

Le profil 4.0.0 est volontairement **à double hybridation** : l’établissement de clé combine ML-KEM-1024 et ECDHE P-384 éphémère avec `SecP384r1MLKEM1024`, tandis que l’authentification du pair exige à la fois le TLS mutuel ML-DSA-87 et une preuve ECDSA P-384 distincte, liée à la session. Les connexions externe et interne utilisent TLS 1.3 et l’unique suite `TLS_AES_256_GCM_SHA384`. Chaque négociation dérive de nouvelles clés de trafic. La reprise de session, les tickets et le 0-RTT sont désactivés. Le profil rejette RSA, P-256 et les versions antérieures du protocole.

QUIC et TLS/TCP direct utilisent l’ALPN externe `blockpost-inner-stream/3`. WSS utilise l’ALPN `http/1.1` et accepte `GET /blockpost/v1/tunnel` avec une mise à niveau WebSocket HTTP/1.1 et l’en-tête exact `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. Les autres requêtes reçoivent la page **BlockPost · 403 Forbidden** après la réussite de TLS. L’ALPN interne est `blockpost-inner/4` sur les trois transports.

L’identité `BPI4` associe une clé ML-DSA-87 vérifiée par TLS mutuel à une clé ECDSA P-384 distincte, qui signe une preuve liée à la session. Pour la rotation, les pairs peuvent épingler la racine SLH-DSA-SHAKE-256s `BPR1`. Une déclaration signée par cette racine rattache l’identité opérationnelle `BPI4` pour une durée limitée. L’empreinte `SHA384:` couvre l’intégralité de l’identité. Les bibliothèques tierces peuvent prendre en charge d’autres algorithmes. La passerelle impose ce profil lors de la négociation et de la vérification d’identité. [Protocole](../protocol.md)

Les connexions entrantes et sortantes utilisent des identités et des racines distinctes. L’épinglage, la rotation et la révocation s’appliquent à l’identité de la direction choisie.

## Enregistrer les passerelles de confiance

Activez `allowLearning` sur la route sortante prévue. Le guide de déploiement décrit la fonction `gateway`.

1. Sur les deux passerelles, ouvrez une fenêtre avec `gateway learning enable 2m --from <IP|CIDR>` en indiquant l’adresse ou le réseau attendu du pair.
2. Effectuez une requête sur la route existante. La première requête enregistre un candidat, visible avec `gateway learning pending`. Fermez les deux fenêtres avec `gateway learning disable`.
3. Échangez les rapports de `gateway learning fingerprints` par un canal de confiance. Vérifiez les empreintes SHA-384 complètes et les routes avec `gateway learning compare peer.json`.
4. Sur chaque passerelle, validez l’empreinte vérifiée avec `gateway learning approve SHA384:...` et répétez la requête.

Pour passer à la version 4.0.0, mettez à jour les deux pairs, réémettez leurs certificats de transport, exécutez `gateway init pq` et enregistrez de nouveau les identités vérifiées. [Démarrage rapide](../DEPLOY.md#gateway-learning) · [Migration](../DEPLOY.md#gateway-migration)

## Compiler et déployer

La [version 4.0.0](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/releases/tag/v4.0.0) propose des paquets pour Windows, Linux et macOS en x64 et ARM64, ainsi que pour FreeBSD i386, x64 et ARM64. [Installation sous FreeBSD](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/be489269f66d23578f99d2e29ff52b0389d279b3/docs/FREEBSD.md). La passerelle nécessite .NET et ASP.NET Core Runtime 10.0.16 ou ultérieur, SQLite 3.54.1 ou ultérieur avec prise en charge des mutex, ainsi que l’utilitaire natif adapté à l’architecture.

Sous FreeBSD, utilisez `uname -m` (`i386` → `i386`, `amd64` → `x64`, `arm64` → `arm64`) pour connaître l’architecture, puis installez le paquet correspondant avec le programme d’installation de la version (`install-freebsd.sh`). Sur ARM64, conservez la taille du tampon d’envoi TCP définie par le système. Lors de l’essai sur FreeBSD 15.1 ARM64, elle était de 49 032 octets. [Environnements d’exécution .NET et ASP.NET Core 10.0.16](https://github.com/kdenv2604/runtime/releases/tag/freebsd-v10.0.16)

Compilez la passerelle avec le SDK .NET 10.0.405 ou ultérieur et `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true`. L’utilitaire natif lie statiquement la version OpenSSL 4.1.1 fixée par le projet. La passerelle chiffre ses clés privées dans SQLite avec AES-256-GCM et conserve séparément la clé de déchiffrement. [Compiler l’utilitaire natif](../../tools/blockpost-tls/OPENSSL-SOURCE.md)

[Guide de déploiement](../DEPLOY.md) · [Configurer jusqu’à 64 tunnels simultanés](../DEPLOY.md#gateway-capacity)

## Licence

Le code original de BlockPost est sous licence MIT. Les composants tiers conservent leurs propres licences. [Licence MIT](../../LICENSE) · [Composants et licences](../THIRD-PARTY.md)
