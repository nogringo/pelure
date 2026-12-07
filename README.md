# Pelure

Prototype macOS de routage par app à travers Tor, inspiré de Tor VPN sur Android. Chaque app choisie a son propre circuit Tor, les autres gardent leur connexion normale. Pas pour un usage à risque.

## Fonctionnement

- [core/](core/) : moteur Tor en Rust (Arti), exposé à Swift par une petite interface C.
- [Extension/](Extension/) : extension système avec un proxy transparent (trafic TCP des apps choisies) et un proxy DNS (leurs requêtes DNS passent par Tor, celles des autres apps sont relayées à leur résolveur habituel).
- [Filter/](Filter/) : coupe-circuit, dans une deuxième extension indépendante. Une app choisie n'accède à Internet que si l'extension Tor confirme qu'elle la route. Sans réponse, la connexion est bloquée. Désactiver Pelure à la main lève le blocage.
- [App/](App/) : interface SwiftUI et menu dans la barre des menus.
- [Tests/run.sh](Tests/run.sh) : teste le moteur sur le vrai réseau Tor, sans l'extension.

## Compiler

Il faut Xcode, Rust, XcodeGen et une équipe Apple Developer payante. L'app doit être lancée depuis `/Applications`, sinon macOS refuse l'extension.

```sh
xcodegen
xcodebuild -project Pelure.xcodeproj -scheme Pelure -derivedDataPath build -allowProvisioningUpdates DEVELOPMENT_TEAM=<équipe> build
```

## Limites connues

- Le coupe-circuit ne protège pas si sa propre extension plante, ni pendant une mise à jour des extensions.
- Après un redémarrage du Mac, les apps choisies restent bloquées quelques secondes, jusqu'à ce que Pelure, lancée à l'ouverture de session, relance Tor. Si ce lancement est désactivé, elles restent bloquées jusqu'à l'ouverture de Pelure.
- Certains sites bloquent Tor et restent inaccessibles, même après les trois tentatives sur des circuits différents.
- Les connexions ouvertes avant l'activation restent directes : relancer l'app concernée.
- L'UDP des apps choisies est bloqué (QUIC, appels audio et vidéo), car Tor ne transporte que le TCP.
- Le réseau local reste accessible en direct.
- Un nouveau circuit est utilisé environ toutes les 10 minutes pour les nouvelles connexions, comme dans Tor.
- Pas de bridges, donc inutilisable là où Tor est bloqué.
- Un navigateur ordinaire reste identifiable par son empreinte et ses cookies. Pour l'anonymat, utiliser Tor Browser.
