# KyberVault

KyberVault chiffre des fichiers et des dossiers dans une interface de bureau, entièrement hors ligne. La première version cible Windows 11 x64, macOS 15 sur Intel et Apple Silicon, et Ubuntu 24.04 x64.

## Utilisation

Déposez des fichiers et des dossiers dans la fenêtre ou ouvrez-les avec les sélecteurs. KyberVault affiche **Chiffrer** pour un lot de fichiers ou de dossiers et **Déchiffrer** lorsqu’il reconnaît un coffre. Le coffre préserve l’arborescence et les dossiers vides.

| Mode | Ce qu’il faut pour ouvrir le coffre | Format |
|---|---|---|
| Clé post-quantique | La clé privée age hybride ML-KEM-768 + X25519 | `.tar.age` |
| Parano | La clé privée hybride et la phrase générée pour ce coffre | `.tar.age.pgp` |

Le chiffrement utilise automatiquement la clé post-quantique du destinataire. Cochez **Mode Parano** pour ajouter la couche protégée par une phrase indépendante.

Le menu **Clés** permet de créer une clé post-quantique, de sauvegarder l’identité privée dans un fichier age protégé par sa propre phrase et de partager sa clé publique. Vérifiez l’empreinte de la clé publique du destinataire par un canal de confiance. Pour restaurer un coffre Parano depuis une sauvegarde de clé, conservez la phrase du coffre et celle de la sauvegarde séparément.

Pour restaurer, ouvrez un coffre seul. KyberVault vérifie son en-tête et demande les secrets nécessaires. Le contenu est restauré dans un nouveau dossier. Les anciens coffres protégés par une phrase secrète peuvent aussi être ouverts.

## Formats

- [age](https://c2sp.org/age) chiffre le TAR en flux avec ChaCha20-Poly1305 à partir d’une clé de fichier aléatoire de 128 bits. Les coffres à phrase et les sauvegardes de clé utilisent scrypt avec `logN=18`, également plafonné à 18 en lecture.
- **Parano** ajoute une couche OpenPGP binaire [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html) avec une clé de session AES-256-GCM indépendante. Argon2id protège cette clé avec 64 Mio, trois passes et quatre voies. Les paquets sont SKESK v6 et SEIPD v2, avec des blocs de 64 Kio et un contenu littéral binaire. Les dix mots de la phrase sont tirés indépendamment dans la liste EFF de 7 776 mots.
- Pour récupérer hors de KyberVault, ouvrez un coffre `.tar.age` avec age 1.4 et extrayez le TAR. Pour un coffre Parano, ouvrez d’abord l’enveloppe avec un outil OpenPGP compatible RFC 9580, GCM et Argon2id, puis utilisez age et tar. La sauvegarde privée est une identité age standard encapsulée dans un fichier age à phrase secrète.

Le modèle de menace couvre la copie et l’altération du coffre. L’appareil, la session et la vérification de la clé publique restent dans le périmètre de confiance. Les résultats sont publiés à une nouvelle destination après vérification de l’intégrité. Une interruption brutale peut laisser un dossier temporaire privé `.kybervault-*` dans le dossier de destination.

## Développer

Avec Go 1.27.4 et la chaîne C de votre plateforme prête pour Fyne, les commandes suivantes exécutent les tests puis lancent l’application. [Prérequis de Fyne](https://docs.fyne.io/started/quick/)

```sh
go test -mod=readonly ./...
go run -mod=readonly ./cmd/kybervault
```

Le moteur et l’interface se testent séparément. Les instructions pour les paquets natifs, les signatures et les attestations sont dans [le guide de publication](packaging/README.md).

KyberVault est distribué sous [licence Apache-2.0](LICENSE). L’attribution de la liste de mots est dans [NOTICE](NOTICE).
