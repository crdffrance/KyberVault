# CRDF KyberVault

[CRDF Labs](https://www.crdf.fr/) · [Télécharger depuis GitHub Releases](https://github.com/crdffrance/KyberVault/releases) · [Livre blanc de sécurité](docs/SECURITY_WHITEPAPER.fr.md) · [English](README.md) · [État des builds](https://github.com/crdffrance/KyberVault/actions)

CRDF KyberVault chiffre des fichiers et des dossiers localement. La première version cible Windows 11 x64, macOS 15 et ultérieur sur Intel et Apple Silicon, et Ubuntu 24.04 x64. Le chiffrement et le déchiffrement fonctionnent hors ligne ; la recherche de mises à jour contacte GitHub Releases.

## Télécharger

La version stable [v0.1.4](https://github.com/crdffrance/KyberVault/releases/tag/v0.1.4) ajoute les noms de coffre aléatoires, des contrôles d’espace disque et des diagnostics locaux. Le format des coffres reste inchangé. Choisissez le paquet de votre système dans **Assets** et testez une restauration avant de supprimer des originaux. Consultez la [revue de sécurité de la v0.1.3](docs/SECURITY_REVIEW_V0.1.3.fr.md) et les [tests de compatibilité](docs/TESTING.fr.md). Chaque push réussi sur `main` publie également une préversion de développement avec les paquets testés, les empreintes SHA-256, l’inventaire CycloneDX des dépendances et les attestations de provenance GitHub.

Les versions Alpha, Bêta et Stable restent sur les canaux numérotés et ne passent pas automatiquement sur les builds de développement `main`. Les installations alpha et bêta peuvent recevoir cette version stable depuis leur canal actuel. **Si vous utilisez v0.1.1-alpha.5, cliquez deux fois sur Mises à jour :** installez la [version relais signée v0.1.1-alpha.6](https://github.com/crdffrance/KyberVault/releases/tag/v0.1.1-alpha.6), redémarrez, puis installez [v0.1.4](https://github.com/crdffrance/KyberVault/releases/tag/v0.1.4). L’ancien vérificateur alpha.5 ne reconnaît pas directement les tags bêta ou stables. L’installation manuelle de v0.1.4 reste possible. Les tags protégés `vX.Y.Z-alpha.N`, `vX.Y.Z-beta.N` et `vX.Y.Z` publient respectivement les versions alpha, bêta et stables.

| Système | Fichier `v0.1.4` |
|---|---|
| Windows 11 x64 | `KyberVault-v0.1.4-windows-amd64.exe` |
| macOS 15+, Intel | `KyberVault-v0.1.4-macos-amd64-unsigned.tar.gz` |
| macOS 15+, Apple Silicon | `KyberVault-v0.1.4-macos-arm64-unsigned.tar.gz` |
| Ubuntu 24.04 x64 | `KyberVault-v0.1.4-linux-amd64.deb` ou `.tar.gz` |

Ces versions ne sont **pas signées avec des certificats Windows ou Apple**, et les paquets macOS ne sont **pas notarisés**. Leur bundle macOS possède une signature ad hoc valide en interne, mais Gatekeeper demande toujours une autorisation explicite. Vérifiez les sommes SHA-256 et la [provenance des builds et les instructions d'installation](packaging/README.fr.md) avant utilisation.

## Mises à jour automatiques

Par défaut, CRDF KyberVault consulte GitHub Releases après le démarrage. **Réglages → Canal** permet de choisir Stable (versions stables), Bêta (bêtas et stables) ou Alpha (alphas, bêtas et stables) pour les versions numérotées. Le choix initial correspond à la version installée. Seules les versions strictement plus récentes sont proposées ; sélectionner Alpha ne permet pas de revenir en arrière depuis une bêta ou une version stable. Les builds de développement `main` gardent leur canal distinct ; passer vers ou depuis une version numérotée demande une installation manuelle. Décochez **Réglages → Vérifier au démarrage** pour désactiver cette connexion au lancement. La recherche manuelle reste disponible via **Mises à jour** dans l’en-tête ou **Mises à jour → Vérifier les mises à jour** dans la barre de menus. Sous macOS, cette barre se trouve tout en haut de l’écran, hors de la fenêtre. L'installation ne démarre qu'après un clic sur **Installer**. L'application vérifie la signature ML-DSA-65 du manifeste, puis la taille et l'empreinte SHA-256 du paquet téléchargé ; elle revérifie le tout avant de remplacer l'application. Les Releases non signées sont ignorées. La recherche de mises à jour n'envoie ni coffre ni clé.

Windows remplace le `.exe` autonome ; macOS remplace `KyberVault.app` après contrôle de la signature du bundle ; Linux met à jour le binaire portable ou passe par `pkexec`/`dpkg` pour un `.deb`. Pour Debian, le processus privilégié vérifie d'abord une copie privée appartenant à root, puis remet cette copie à `dpkg`. Le dossier d'installation doit être modifiable, ou le système doit autoriser le gestionnaire de paquets. Cette signature de mise à jour est distincte des signatures Apple Developer ID et Windows Authenticode : des alertes du système peuvent subsister. [Configuration de la clé et limites](packaging/README.fr.md#signature-des-mises-à-jour-automatiques)

Si une ancienne version affiche **`update check failed: release list exceeds its size limit`**, installez manuellement [main-b87bb71](https://github.com/crdffrance/KyberVault/releases/tag/main-b87bb71c07f8efb2f10dda7c7989916398054a77) ou une préversion `main` plus récente. Le vérificateur concerné ne peut pas découvrir sa propre correction. Choisissez le paquet adapté, vérifiez-le et remplacez l’ancienne application ; vos coffres et sauvegardes de clés n’ont pas à être recréés. Le vérificateur corrigé consulte les 30 releases GitHub les plus récentes par pages limitées à 10 entrées et continue d’exiger un manifeste de mise à jour signé. [Installation manuelle et vérification](packaging/README.fr.md#corriger-une-erreur-de-recherche-de-mise-à-jour)

## Captures d’écran

Ces captures de la v0.1.4 utilisent des fichiers, clés et mesures d’exemple. Les valeurs de débit illustrent l’interface.

**Un seul espace pour les fichiers, les dossiers et les coffres.**

![Accueil de CRDF KyberVault avec la version, les boutons Mises à jour, Réglages et À propos, et la sélection de fichiers et dossiers](docs/screenshots/home-fr.png)

**Dans Réglages, choisissez la langue, l’apparence, les notifications et le canal de mise à jour.**

![Réglages de CRDF KyberVault avec la langue, l’apparence, le canal Stable et la vérification au démarrage cochée par défaut](docs/screenshots/settings-fr.png)

**Chiffrement post-quantique avec la cascade Parano et les options d’archive.**

![CRDF KyberVault chiffre un fichier et un dossier avec une clé post-quantique, le mode Parano et l’arrondi de taille](docs/screenshots/encrypt-parano-fr.png)

**Les options d’archive permettent de donner un nom aléatoire au coffre, de le compresser, de le fractionner et d’ajouter des données de correction.**

![Options d’archive avec nom aléatoire et coffre Ultra Parano fractionné](docs/screenshots/encrypt-ultra-fr.png)

**Un fichier seul donne son nom au coffre proposé ; la phrase secrète donne accès aux deux cascades et au fichier-clé facultatif.**

![CRDF KyberVault affiche la protection par phrase, les options Parano et Ultra Parano et le nom de coffre proposé Rapport annuel.pdf.tar.age](docs/screenshots/encrypt-passphrase-fr.png)

**Le déchiffrement apparaît automatiquement quand un coffre est sélectionné, avec le contrôle de signature.**

![CRDF KyberVault affiche le formulaire de déchiffrement et la confirmation pour un coffre non signé](docs/screenshots/decrypt-fr.png)

<details>
<summary>Voir le bilan en mode sombre et un exemple de diagnostic local</summary>

![Bilan après chiffrement avec durée, débit moyen, taille finale et gain net](docs/screenshots/completion-fr.png)

![Aperçu du diagnostic local avant export pour un manque d’espace](docs/screenshots/diagnostic-fr.png)

</details>

## Utilisation

Déposez des fichiers et des dossiers dans la fenêtre ou ouvrez-les avec les sélecteurs. CRDF KyberVault affiche **Chiffrer** pour un lot de fichiers ou de dossiers et **Déchiffrer** lorsqu’il reconnaît un coffre. L’archive est automatique : fichiers, dossiers et exécutables binaires sont réunis dans un seul coffre sans case supplémentaire. Le coffre préserve l’arborescence et les dossiers vides. Sur les systèmes Unix, les exécutables restaurés conservent le droit d’exécution du propriétaire. Les liens symboliques et fichiers spéciaux ne sont pas inclus.

Avec un seul élément sélectionné, le nom proposé reprend celui du fichier ou du dossier : `rapport.pdf` devient `rapport.pdf.tar.age`, `rapport.pdf.tar.age.pgp` en mode Parano ou `rapport.pdf.tar.age.pgp.ascon` en mode Ultra Parano. Pour plusieurs éléments, le nom proposé est `Archive`. La destination reste modifiable avant chiffrement. La version actuelle apparaît dans l’en-tête ; cliquez sur **À propos** pour voir la version complète et le numéro de build. La même fenêtre est accessible depuis **Aide → À propos de KyberVault** dans la barre de menus. Ouvrez **Réglages** dans l’en-tête ou **Réglages → Préférences** dans le menu pour choisir la langue, suivre l’apparence claire/sombre du système ou la remplacer, choisir le canal des mises à jour signées et configurer la recherche au démarrage. Les choix sont conservés au prochain lancement.

Pendant le chiffrement, le déchiffrement et la création des données de correction, la zone d'état affiche les données traitées, la progression, le débit et une estimation du temps restant. Le contrôle final de l'intégrité est affiché séparément, car sa durée ne peut pas être déduite du nombre d'octets.

### Nouveautés de la v0.1.4

- **Nom du coffre** — Dans **Options d’archive**, cochez **Nom de coffre aléatoire** pour masquer le nom de la source. L’extension et la taille approximative restent visibles. Les noms d’origine sont conservés à l’intérieur. Décochez l’option pour retrouver le nom proposé ou saisissez un autre nom dans **Modifier**. L’option reste active pendant la session. Si vous videz la sélection, la suivante recevra un nouveau nom.
- **Presse-papiers** — Après un clic sur **Copier** pour une phrase secrète, KyberVault tente de la retirer après 30 secondes ou à la fermeture normale de la fenêtre si le texte correspond toujours. Une nouvelle copie relance le délai. Les clés publiques, les copies manuelles depuis un champ et l’historique du système restent hors de ce mécanisme.
- **Suivi** — La progression apparaît également dans la barre des tâches Windows et le Dock macOS lorsque le pourcentage est connu. Le bilan de réussite donne la durée, le débit moyen sur la durée totale et la taille produite. Le gain net éventuel compare le coffre complet aux données sources, correction et remplissage compris.
- **Notifications** — Activées par défaut, elles signalent la réussite ou l’échec du chiffrement et du déchiffrement sans nom de fichier. Vous pouvez les désactiver dans **Réglages**. Le système peut demander une autorisation ou en limiter l’affichage.
- **Raccourcis** — Ouvrez un fichier avec `Ctrl+O`, ajoutez un dossier avec `Ctrl+Maj+O` et ouvrez les réglages avec `Ctrl+,`. Sur macOS, utilisez `⌘` à la place de `Ctrl`.
- **Espace disque** — Avant de chiffrer, KyberVault estime le minimum nécessaire sur le volume cible. Il vérifie aussi la place pour les données de correction et chaque fichier à restaurer. Le contenu compressé peut demander bien plus que ce minimum. L’espace ne peut pas être réservé et certains volumes ne communiquent aucune estimation.
- **Diagnostic local** — En cas d’échec, cliquez sur **Diagnostic…**, vérifiez l’aperçu puis utilisez **Exporter…** pour choisir un dossier. Le rapport JSON comprend la version, le système, l’architecture, l’opération, l’étape, la catégorie d’erreur et parfois le pourcentage. Il exclut les noms, chemins, messages bruts et secrets. Aucun envoi automatique n’a lieu.

### Modes de protection

| Protection | Cascade | Ce qu’il faut pour ouvrir le coffre | Format |
|---|---|---|---|
| Clé post-quantique (par défaut) | Standard | La clé privée age hybride ML-KEM-768 + X25519 | `.tar.age` |
| Phrase secrète | Standard | La phrase choisie au chiffrement | `.tar.age` |
| Clé post-quantique | Parano | La clé privée hybride et la phrase générée pour ce coffre | `.tar.age.pgp` |
| Phrase secrète | Parano | La phrase choisie au chiffrement | `.tar.age.pgp` |
| Clé post-quantique | Ultra Parano | La clé privée hybride et la phrase générée pour ce coffre | `.tar.age.pgp.ascon` |
| Phrase secrète | Ultra Parano | La phrase choisie au chiffrement | `.tar.age.pgp.ascon` |

Choisissez **Clé post-quantique** ou **Phrase secrète**, puis cochez éventuellement **Mode Parano** pour deux familles de chiffrement ou **Mode Ultra Parano** pour trois. Les deux cases sont exclusives. Avec une clé, sélectionnez la clé publique du destinataire. Vous pouvez ajouter une clé post-quantique de secours conservée hors ligne ; chacune des clés privées permet d’ouvrir le coffre. Parano et Ultra Parano exigent alors une phrase supplémentaire générée pour le coffre. Avec une phrase seule, KyberVault propose une phrase générée de dix mots ; choisissez entre 8 et 24 mots, ou saisissez et confirmez votre propre phrase. Cette même phrase déverrouille toutes les couches de la cascade choisie. À l’ouverture d’un coffre Parano, sélectionnez une clé privée uniquement si elle a servi à sa création.

Le **fichier-clé facultatif** ajoute un second facteur aux coffres protégés par phrase seule, y compris Parano et Ultra Parano. Créez un fichier `.kvkey` aléatoire de 256 bits dans l’interface, conservez-en une copie séparée, puis sélectionnez-le avant de chiffrer. L’en-tête du coffre indique au formulaire de restauration quand le demander. Le fichier-clé exact et la phrase sont tous deux nécessaires ; perdre l’un des deux empêche la restauration. Le fichier-clé ne s’ajoute pas à la protection par clé publique.

**Compresser avant chiffrement** applique DEFLATE à l’archive TAR. Cela réduit les données répétitives, mais les fichiers déjà compressés peuvent peu diminuer. La compression peut révéler des relations approximatives entre les tailles d’entrée ; évitez de mêler des secrets et du texte contrôlé par un tiers dans un même coffre compressé. Le flux décompressé est limité en taille et reste entièrement authentifié avant publication. Les anciens coffres sans compression restent lisibles.

**Parties** crée un dossier `.kvparts` avec des morceaux numérotés du texte chiffré et un manifeste. Choisissez des parties de 1 ou 4 Gio ; redéposez tout le dossier `.kvparts` dans KyberVault pour restaurer sans assembler au préalable une seconde copie complète du texte chiffré. Conservez toutes les parties et le manifeste. La **correction d’erreurs** ajoute dans ce dossier des données Reed–Solomon, avec deux fragments de parité pour 32 fragments de données, soit environ 6,3 % d’espace supplémentaire. Elle peut réparer jusqu’à deux fragments altérés de 64 Kio par bande de 2 Mio si les parties conservent leur longueur. Elle ne répare pas la perte arbitraire de grandes parties entières. Le texte chiffré réparé est ensuite déchiffré et authentifié normalement ; aucun contenu corrompu n’est publié. Créer et lire la correction prend davantage de temps et d’espace. Un fichier `.sig` détaché reste à côté du dossier `.kvparts` entier.

La restauration crée les fichiers en privé dans un dossier temporaire sur le volume de destination, puis les publie après vérification. Pour un coffre de 400 Gio, il faut donc approximativement la taille des fichiers restaurés en espace libre sur ce volume, en plus du coffre stocké et des données de correction éventuelles. Le fractionnement évite une étape de réassemblage du texte chiffré, mais ne supprime pas ce besoin d’espace pour les fichiers en clair. En cas d’échec sur un grand coffre, conservez l’original et les informations sur l’espace disponible pour le diagnostic.

**Arrondir la taille du coffre** ajoute un remplissage de zéros authentifié dans le flux chiffré. Les petits coffres sont arrondis par 64 Kio, les moyens par 1 Mio et les grands par 16 Mio. La taille approximative reste visible et cette option augmente l’espace utilisé.

Les coffres protégés par une phrase seule, y compris en mode Parano ou Ultra Parano, n'utilisent pas le mécanisme de clé publique post-quantique. Leur résistance aux essais dépend de cette phrase et de l’éventuel fichier-clé ; préférez une phrase générée de dix mots ou davantage. Les couches supplémentaires n’ajoutent aucune entropie à une phrase faible ou réutilisée. Avec une clé, conservez la sauvegarde privée et sa phrase séparément, puis testez une restauration complète avant de compter sur un coffre. Ne supprimez jamais les originaux avant d'avoir confirmé leur récupération.

Le menu **Clés** permet de créer une clé post-quantique, de sauvegarder l’identité privée dans un fichier age protégé par sa propre phrase et de partager sa clé publique. Vérifiez l’empreinte de la clé publique du destinataire par un canal de confiance. Pour restaurer un coffre Parano ou Ultra Parano depuis une sauvegarde de clé, conservez la phrase du coffre et celle de la sauvegarde séparément.

Pour un coffre partagé, **Clés → Créer une clé de signature** crée une sauvegarde de clé ML-DSA-65 distincte et sa clé publique. **Fichier → Signer un coffre** accepte un fichier coffre ou un dossier `.kvparts` et place un fichier détaché `.sig` à côté. Transmettez le coffre et son `.sig`, puis communiquez la clé publique de signature par un canal fiable. Quand le `.sig` est présent, KyberVault exige cette clé publique et vérifie la signature avant de publier les fichiers restaurés. L’ouverture d’un coffre non signé demande désormais de confirmer explicitement qu’aucune signature n’est attendue. Si vous attendiez une signature mais que le `.sig` manque, arrêtez-vous : le coffre chiffré seul ne permet pas de déduire qu’il avait été signé. La signature identifie le signataire du fichier chiffré ; elle ne chiffre pas le contenu.

Pour restaurer, ouvrez un coffre seul ou déposez-le dans la même fenêtre. KyberVault vérifie son en-tête, demande les secrets nécessaires et propose un nouveau dossier de destination.

L’interface suit la langue du système au premier lancement. Elle s’affiche en français sur un système francophone et en anglais dans les autres cas. Le menu **Langue / Language** permet de choisir le français ou l’anglais. KyberVault mémorise ce choix pour les prochains lancements. Changer de langue conserve la clé de secours et l’arrondi de taille ; les phrases de déchiffrement doivent être ressaisies.

## Formats

- age chiffre le TAR en flux avec ChaCha20-Poly1305 à partir d’une clé de fichier aléatoire de 128 bits. Les coffres à phrase et les sauvegardes de clé utilisent scrypt avec `logN=18`, également plafonné à 18 en lecture. [Spécification age](https://c2sp.org/age)
- **Parano** ajoute une couche OpenPGP binaire avec une clé de session AES-256-GCM indépendante. Argon2id protège cette clé avec 64 Mio, trois passes et quatre voies. Les paquets sont SKESK v6 et SEIPD v2, avec des blocs de 64 Kio et un contenu littéral binaire. Les dix mots de la phrase sont tirés indépendamment dans la liste EFF de 7 776 mots. [OpenPGP RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html) · [Attribution de la liste de mots](NOTICE)
- **Ultra Parano** ajoute autour du coffre Parano des blocs Ascon-128a v1.2 authentifiés de 64 Kio. Une dérivation Argon2id distincte utilise un nouveau sel aléatoire, 64 Mio, trois passes et quatre voies. Un bloc final authentifié détecte les troncatures et les octets ajoutés. Les trois familles sont ChaCha20-Poly1305, AES-256-GCM et Ascon-128a ; le mécanisme hybride ML-KEM-768 + X25519 n’est utilisé que si la protection par clé est sélectionnée. La version Ascon-128a v1.2 de CIRCL diffère du format Ascon-AEAD128 normalisé plus tard dans NIST SP 800-232, et cette couche externe utilise une clé de 128 bits. Ajouter des couches accroît la complexité et ne remplace pas une revue cryptographique indépendante. [Paquet Ascon de CIRCL](https://pkg.go.dev/github.com/cloudflare/circl/cipher/ascon)
- Les signatures détachées facultatives emploient l’implémentation ML-DSA-65 de Go sur le SHA-512 du coffre chiffré complet, avec le contexte applicatif `KyberVault archive SHA-512 v1`. La graine de signature privée est conservée dans une sauvegarde age distincte protégée par phrase. Le fichier `.sig` est un format KyberVault, et non une signature OpenPGP générique.
- Pour récupérer hors de KyberVault un coffre sans compression, sans parties et sans fichier-clé, ouvrez un `.tar.age` avec age 1.4 et extrayez le TAR. Pour un coffre Parano, ouvrez d’abord l’enveloppe avec un outil OpenPGP compatible RFC 9580, GCM et Argon2id, puis utilisez age et tar. Ultra Parano ajoute une enveloppe Ascon propre à KyberVault, à enlever avant la couche OpenPGP ; age ou OpenPGP seuls ne peuvent pas l’ouvrir. Les coffres compressés, fractionnés ou à fichier-clé exigent d’abord de traiter leur format KyberVault décrit ici. La sauvegarde privée est une identité age standard encapsulée dans un fichier age à phrase secrète.

Le modèle de menace couvre la copie et l’altération du coffre. L’appareil, la session et la vérification de la clé publique restent dans le périmètre de confiance. Les résultats sont publiés à une nouvelle destination après vérification de l’intégrité. Une interruption brutale peut laisser un dossier temporaire privé `.kybervault-*` dans le dossier de destination. [Livre blanc de sécurité et limites de la revue de source](docs/SECURITY_WHITEPAPER.fr.md)

[Format des options d’archive et des données de correction](docs/ARCHIVE_FORMAT.fr.md)

## Développer

Avec Go 1.27.5 et la chaîne C de votre plateforme prête pour Fyne, les commandes suivantes exécutent les tests puis lancent l’application. [Prérequis de Fyne](https://docs.fyne.io/started/quick/)

```sh
go test -mod=readonly ./...
go run -mod=readonly ./cmd/kybervault
```

Le moteur et l’interface se testent séparément. Le test `docscreenshot` produit les seize captures à partir de l’interface Fyne réelle avec des données d’exemple ; la CI Linux les joint aux pull requests dans l’artefact `documentation-screenshots` pour vérification. Les instructions pour les paquets natifs, les signatures et les attestations sont dans le guide de publication. [Guide de publication](packaging/README.fr.md)

Chaque pull request et push sur `main` exécute sans cache les tests de chiffrement et déchiffrement sur Windows, macOS Intel, macOS Apple Silicon et Linux. Les tests de bout en bout couvrent les six combinaisons de protection et de cascade avec fichiers, dossiers, fichiers vides et binaires, droits d’exécution et arrondi de taille. D’autres scénarios rejettent les mauvais secrets, les coffres altérés, l’annulation et les destinations existantes ; ils restaurent aussi un coffre Parano signé avec sa clé de secours. Linux exécute les tests avec le détecteur de concurrence, et une tâche hebdomadaire soumet les chemins d’archive et en-têtes chiffrés au fuzzing. [Workflow CI](.github/workflows/ci.yml) · [Workflow fuzz](.github/workflows/fuzz.yml)

Chaque job GitHub Actions commence par [StepSecurity Harden-Runner](https://github.com/step-security/harden-runner) Community en mode audit. Il surveille le réseau et l’activité des jobs sur les runners hébergés par GitHub ; il ne modifie pas le chiffrement de l’application et ne remplace pas une revue indépendante. L’action est figée sur un commit et ses observations sont accessibles dans les résumés des jobs.

[Matrice de tests automatisés, commandes locales et contrôles de plateforme restants](docs/TESTING.fr.md)

Le code source est sous licence Apache-2.0. L’attribution de la liste de mots est dans `NOTICE`. [Licence](LICENSE) · [Attribution](NOTICE)
