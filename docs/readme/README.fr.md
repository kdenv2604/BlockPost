# BlockPost

[Toutes les langues](../../README.md)

BlockPost relie des systèmes de confiance par des tunnels chiffrés. La passerelle utilise le même profil de tunnel TCP signé sur QUIC, WSS et TLS/TCP. Le proxy CONNECT local facultatif accepte uniquement les couples hôte-port configurés et tente les transports activés dans l’ordre **QUIC → WSS → TLS/TCP**. Chaque tunnel accepté aboutit au service TCP local autorisé. Les requêtes d’un navigateur reçoivent la page **BlockPost · 403 Forbidden**, qui suit le thème clair ou sombre du navigateur.

## Installation

**BlockPost Gateway** inclut des modèles nginx et systemd pour Linux et nécessite ASP.NET Core Runtime 10 ainsi que SQLite 3.37 ou une version ultérieure avec prise en charge des mutex. [Télécharger Gateway 1.2.3 et sa somme SHA‑256](https://github.com/kdenv2604/BlockPost/releases/tag/v1.2.3)

Les tests de bout en bout de Gateway ont été réalisés sous Linux. L’utilitaire QUIC a été compilé de façon croisée pour FreeBSD i386. Le guide de déploiement détaille CONNECT et les transports directs. **BlockPost Server** fournit une administration locale et des modes d’échange supplémentaires. Son guide couvre la configuration à partir des sources. [Déploiement de Gateway](../DEPLOY.md) · [Configuration de Server](../SERVER.md)

Synchronisez les horloges des deux systèmes via NTP. La tolérance recommandée est de **60 secondes** pour les horodatages des clients dont l’horloge est en avance. La passerelle vérifie séparément le délai de validité signé et rejette les requêtes expirées.

La passerelle chiffre les clés privées avec AES-256-GCM avant de les stocker dans SQLite. La clé de déchiffrement est conservée séparément et transmise au service par systemd sous forme de secret.

## Mode d’apprentissage des passerelles

Le mode d’apprentissage est désactivé par défaut. Pour l’utiliser, configurez le socket Unix `BLOCKPOST_LEARNING_SOCKET=/run/blockpost-gateway/learning.sock` derrière un point d’accès HTTPS dédié. Ce point d’accès accepte uniquement les certificats clients TLS délivrés par l’autorité de certification de confiance des passerelles partenaires. Le point d’accès WSS des tunnels habituels reste distinct.

Définissez d’abord la fonction shell `gateway`. Elle exécute les commandes avec le compte du service, sa configuration et la clé de déverrouillage de son magasin. [Configurer la fonction et l’accès HTTPS](../DEPLOY.md#gateway-learning)

1. Sur chaque passerelle qui doit recevoir des connexions, ouvrez par exemple une fenêtre de deux heures avec `gateway learning enable 2h`. Consultez l’heure de fin avec `gateway learning status`.
2. Sur la passerelle émettrice, lancez `gateway learning introduce /etc/blockpost-gateway/peer.json`. Répétez l’opération dans l’autre sens si les deux passerelles doivent accepter des connexions.
3. Pour fermer la fenêtre plus tôt, lancez `gateway learning disable`. Les passerelles déjà enregistrées conservent leur accès à la route TCP locale configurée.

## Compiler à partir du code source

Utilisez le SDK .NET 10 et exécutez `dotnet build BlockPost.slnx -c Release`. Sous Windows, Go 1.26.4 doit également être accessible dans le `PATH`.

## Licence

Le code original de BlockPost est sous licence MIT. Les composants tiers conservent leurs propres licences. [Licence MIT](../../LICENSE) · [Composants et licences](../THIRD-PARTY.md)
