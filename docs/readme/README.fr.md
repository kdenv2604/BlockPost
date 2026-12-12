# BlockPost Quantum-Safe Gateway

Protection post-quantique

[Toutes les langues](../../README.md#languages)

BlockPost est une passerelle open source qui permet de placer rapidement des services TCP existants derrière des tunnels chiffrés entre systèmes de confiance. Le proxy CONNECT local facultatif accepte les couples hôte-port configurés. Les trois transports acheminent les données applicatives sous forme de flux TCP jusqu’au service autorisé. La passerelle essaie les transports activés dans l’ordre **QUIC → WSS → TLS/TCP** et ne passe au suivant qu’en cas d’indisponibilité. Un échec de la vérification TLS, de l’identité ou de la route met fin à la tentative.

## Protocole 4.0.0

Le profil 4.0.0 est volontairement **à double hybridation** : l’établissement de clé combine ML-KEM-1024 et ECDHE P-384 éphémère avec `SecP384r1MLKEM1024`, tandis que l’authentification du pair exige à la fois le TLS mutuel ML-DSA-87 et une preuve ECDSA P-384 distincte, liée à la session. Les connexions externe et interne utilisent TLS 1.3 et l’unique suite `TLS_AES_256_GCM_SHA384`. Chaque négociation dérive de nouvelles clés de trafic. La reprise de session, les tickets et le 0-RTT sont désactivés. Le profil rejette RSA, P-256 et les versions antérieures du protocole.

| Segment de connexion | ALPN |
| --- | --- |
| QUIC externe et TLS/TCP direct | `blockpost-inner-stream/3` |
| WSS externe | `http/1.1` |
| TLS interne pour tous les transports | `blockpost-inner/4` |

WSS n’accepte que `GET /blockpost/v1/tunnel` avec une mise à niveau WebSocket en HTTP/1.1 et l’en-tête exact `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. Après une négociation TLS réussie, les autres requêtes reçoivent la page **BlockPost · 403 Forbidden**.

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

Choisissez l’archive signée correspondant à votre système et à votre architecture dans la [version 4.0.0](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/releases/tag/v4.0.0). Avant l’extraction, vérifiez les deux signatures de `SHA384SUMS` (ML-DSA-87 et SLH-DSA-SHAKE-256s) à l’aide des clés de confiance de la version, puis vérifiez la somme SHA-384 de l’archive.

La passerelle requiert les environnements d’exécution .NET et ASP.NET Core à partir de la version 10.0.16 et SQLite 3.54.1 ou ultérieur avec prise en charge des mutex. L’archive contient l’utilitaire natif `BlockPost.Quic` pour l’architecture correspondante.

- **Windows x64/ARM64.** Installez séparément les deux environnements d’exécution et SQLite. [Installation](../WINDOWS.md)
- **Linux x64/ARM64.** Requiert glibc 2.34 ou ultérieur. Avant d’exécuter `sudo sh install.sh 4.0.0`, installez les deux environnements d’exécution, SQLite, systemd et OpenSSL 3.5 ou ultérieur. Exécutez le script depuis une copie de confiance du dépôt. [Installation](../DEPLOY.md)
- **macOS.** Installez séparément les deux environnements d’exécution et SQLite. Les archives corrigées de la version 4.0.0 prennent en charge macOS 15 et les versions ultérieures. Utilisez x64 sur les Mac Intel et ARM64 sur Apple Silicon. [Installation](../MACOS.md)
- **FreeBSD.** Utilisez le script d’installation d’une copie de confiance de la version (FreeBSD 14.5 i386 ou 15.1 x64/ARM64). Il vérifie l’archive, télécharge les environnements vérifiés 10.0.16 et installe SQLite 3.55.0 fourni avec l’archive. Sur ARM64, conservez la taille du tampon d’envoi TCP définie par le système. [Installation](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/366ddc1f9d1f34e24192d36b39a933f5b31a4312/docs/FREEBSD.md)

La [démo Docker Compose](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/13b5177bf7dd34804c9f4bd33c2f5a4bb88c5f27/demo/README.md) vérifie automatiquement deux passerelles de test en local. Lors de la première connexion entre deux passerelles de production, comparez et validez leurs empreintes par un canal de confiance, comme indiqué ci-dessus.

Compilez la passerelle avec le SDK .NET 10.0.405 ou ultérieur et `dotnet publish src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true -p:Version=4.0.0 -o ./app`. L’utilitaire natif lie statiquement la version OpenSSL 4.1.1 fixée par le projet. La passerelle chiffre ses clés privées dans SQLite avec AES-256-GCM et conserve séparément la clé de déchiffrement. [Compiler l’utilitaire natif](../../tools/blockpost-tls/OPENSSL-SOURCE.md)

[Guide de déploiement](../DEPLOY.md) · [Configurer jusqu’à 64 tunnels simultanés](../DEPLOY.md#gateway-capacity)

## Licence

Le code original de BlockPost est sous licence MIT. Les composants tiers conservent leurs propres licences. [Licence MIT](../../LICENSE) · [Composants et licences](../THIRD-PARTY.md)
