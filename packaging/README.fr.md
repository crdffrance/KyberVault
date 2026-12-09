# Guide de compilation et de publication de CRDF KyberVault

[CRDF Labs](https://www.crdf.fr/) · [English](README.md) · [Releases](https://github.com/crdffrance/KyberVault/releases)

## Distribution et vérification

Chaque push réussi sur `main` publie une préversion de développement immuable `main-<SHA du commit>`. Les tags protégés `vX.Y.Z-alpha.N` et `vX.Y.Z-beta.N` sur `main` publient des préversions numérotées ; les tags protégés `vX.Y.Z` publient des versions stables. Les deux chaînes compilent nativement pour Windows 11 x64, macOS 15 Intel et Apple Silicon, ainsi qu'Ubuntu 24.04 x64. Elles publient un `.exe`, deux bundles macOS `.app` dans des archives `.tar.gz`, un `.deb`, une archive Linux portable, `SHA256SUMS`, un SBOM CycloneDX des dépendances et des attestations GitHub.

Pour la version stable `v0.1.2`, le paquet Debian porte la version `0.1.2` ; Debian le classe après le paquet précédent `0.1.1`. L’application et les fichiers de la Release portent le tag stable.

**L'exécutable Windows ne porte pas de signature Authenticode. L'application macOS possède une signature ad hoc complète du bundle, mais aucun certificat Apple Developer ID ni notarisation.** La signature ad hoc vérifie l'intégrité interne du bundle ; elle n'identifie aucun éditeur et ne rend pas l'application fiable pour Gatekeeper. L'attestation GitHub établit la provenance du build, sans constituer une approbation par le système d'exploitation. Ces limites valent aussi pour les versions numérotées.

Téléchargez le paquet adapté à votre architecture depuis [Releases](https://github.com/crdffrance/KyberVault/releases). Comparez son empreinte SHA-256 avec `SHA256SUMS` et vérifiez l'attestation :

```sh
shasum -a 256 KyberVault-*.tar.gz
gh attestation verify KyberVault-*.tar.gz --repo crdffrance/KyberVault
```

Indiquez le nom exact du fichier téléchargé si plusieurs archives se trouvent dans le même dossier. Sous Windows, utilisez `Get-FileHash FICHIER -Algorithm SHA256` dans PowerShell. [Le guide GitHub](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) précise ce que garantit l'attestation.

## Signature des mises à jour automatiques

L'application contient une clé publique ML-DSA-65. La CI signe `update-manifest.json` avec la clé privée correspondante et publie `update-manifest.sig` avec les paquets. Le manifeste lie le tag, le numéro de build, les noms de paquets, leurs tailles et leurs empreintes SHA-256. L'interface vérifie ces données avant le téléchargement ; un programme auxiliaire les revérifie juste avant l'installation. Une Release non signée ou mal signée n'est jamais installée automatiquement. Cette signature authentifie les métadonnées de mise à jour ; elle ne remplace ni Authenticode, ni Apple Developer ID, ni la notarisation.

La clé privée créée pour ce dépôt se trouve dans le fichier local `.secrets/update-signing-seed.b64`, ignoré par Git. Sauvegardez-la de façon sûre hors de cet ordinateur. Le propriétaire du dépôt doit configurer une fois le secret GitHub Actions :

```sh
gh secret set UPDATE_SIGNING_SEED < .secrets/update-signing-seed.b64
```

Sans ce secret, les workflows continuent à publier les paquets mais omettent les métadonnées de mise à jour ; ces Releases ne peuvent pas être installées automatiquement. Une mauvaise clé fait échouer la publication avant la création de la Release. Ne commitez pas la clé privée et ne la collez pas dans un workflow ou une issue. En cas de perte, la clé publique intégrée doit être changée dans un nouveau build ; les anciennes installations ne peuvent pas faire confiance automatiquement à la nouvelle clé. En cas de compromission, arrêtez les mises à jour signées et diffusez un nouveau build fiable par un autre canal.

Les préversions de développement et les versions numérotées sont deux canaux distincts. Dans **Réglages → Canal**, les versions numérotées proposent Stable (stable uniquement), Bêta (bêta et stable) ou Alpha (alpha, bêta et stable). Le choix par défaut correspond à la version installée ; chaque mise à jour doit être strictement plus récente, même après un changement de canal. Les builds `main` ne peuvent pas changer de canal automatiquement. **v0.1.1-alpha.5 ne reconnaît pas directement les tags bêta ou stables : utilisez Mises à jour pour installer la [version relais signée v0.1.1-alpha.6](https://github.com/crdffrance/KyberVault/releases/tag/v0.1.1-alpha.6), redémarrez, puis utilisez Mises à jour pour installer [v0.1.2](https://github.com/crdffrance/KyberVault/releases/tag/v0.1.2). Les alphas et bêtas avec un vérificateur opérationnel peuvent recevoir la version stable sur leur canal actuel. Les alphas antérieures peuvent encore exiger une installation manuelle.** Par défaut, l'application cherche les mises à jour au démarrage ; **Réglages → Vérifier au démarrage** permet de désactiver ce contrôle. **Mises à jour → Vérifier les mises à jour** reste disponible manuellement, et l'installation demande toujours l'accord. Sous Windows et pour l'archive Linux portable, le dossier d'installation doit être modifiable ; le `.deb` demande `pkexec` et une autorisation du système. Le processus privilégié reçoit le paquet sur son entrée standard et vérifie une copie privée appartenant à root, en contrôlant la taille et SHA-256 signés avant de lancer `dpkg`. Ce flux doit encore être testé avec une vraie politique polkit sur les systèmes Linux ciblés. Sous macOS, l'application doit se trouver dans un bundle `KyberVault.app` modifiable. Gatekeeper peut encore bloquer une mise à jour non notarisée et signée de manière ad hoc.

## Corriger une erreur de recherche de mise à jour

Les builds antérieurs à [main-b87bb71](https://github.com/crdffrance/KyberVault/releases/tag/main-b87bb71c07f8efb2f10dda7c7989916398054a77) peuvent afficher `update check failed: release list exceeds its size limit`. Ils demandaient 30 releases GitHub en une seule réponse, puis rejetaient une liste de plus de 128 Kio. Cet échec survient avant tout téléchargement ou installation ; il ne modifie ni les coffres ni les sauvegardes de clés.

Téléchargez `main-b87bb71` ou une préversion `main` plus récente depuis [Releases](https://github.com/crdffrance/KyberVault/releases). Choisissez `macos-arm64` pour Apple Silicon, `macos-amd64` pour Intel, `windows-amd64` pour Windows ou le paquet Linux adapté. Vérifiez l’empreinte SHA-256 et la provenance comme indiqué ci-dessus, puis installez ce paquet à la place de l’ancienne application. Sous macOS, remplacez le bundle `KyberVault.app` complet sans copier de fichiers à l’intérieur. Une alpha numérotée ne passe pas automatiquement sur une préversion `main` : cette transition exige aussi une installation manuelle.

Le vérificateur corrigé consulte jusqu’à 30 releases par pages de 10, avec une limite de réponse de 1 Mio par page. Il n’accepte toujours une mise à jour qu’après vérification de la signature ML-DSA-65, de la taille et de l’empreinte SHA-256 du paquet.

## Ouverture sous macOS

Après vérification, extrayez l'archive correspondant à votre Mac (`arm64` pour Apple Silicon ; `amd64` pour Intel), puis déplacez `KyberVault.app` dans Applications. Si Gatekeeper le bloque, essayez de l'ouvrir une fois, puis utilisez **Réglages Système → Confidentialité et sécurité → Ouvrir quand même** si vous avez vérifié cette version et lui faites confiance. macOS propose cette exception pour une application donnée ; elle peut être indisponible sur un Mac administré. Ne désactivez pas Gatekeeper globalement et ne supprimez pas l'attribut de quarantaine. [Instructions Apple](https://support.apple.com/fr-fr/102445)

Si macOS signale que l'application est endommagée, contrôlez l'empreinte du téléchargement et la signature du bundle :

```sh
codesign --verify --deep --strict --verbose=2 /Applications/KyberVault.app
```

Une signature invalide indique un bundle endommagé ou modifié : ne contournez pas l'alerte. La CI vérifie le bundle complet après extraction de l'archive de publication.

## Compilation locale

Installez Go 1.27.4 et les [prérequis Fyne de votre plateforme](https://docs.fyne.io/started/quick/). Sur un hôte natif :

```sh
bash packaging/build.sh v0.1.2
```

Le résultat est dans `dist/`. Sous macOS, le script signe le `.app` complet de manière ad hoc puis exécute `codesign --verify --deep --strict` ; il ne soumet rien à Apple. La CI vérifie les paquets et exécute sans cache les tests de chiffrement et déchiffrement sur chaque PR et push sur `main`. La revue des dépendances bloque les PR qui introduisent des vulnérabilités connues de gravité modérée ou supérieure. Le job Linux exécute aussi `govulncheck` et le détecteur de concurrence. Une tâche hebdomadaire teste par fuzzing les chemins d'archive et les en-têtes OpenPGP et Ultra Parano. [Guide des tests automatisés](../docs/TESTING.fr.md)

Avant de compter sur un coffre, sauvegardez séparément la clé privée et sa phrase, puis testez une restauration complète. Gardez les fichiers originaux jusqu'à confirmation de leur récupération.
