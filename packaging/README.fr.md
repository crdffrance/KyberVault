# Guide de compilation et de publication

[English](README.md) · [Releases](https://github.com/crdffrance/KyberVault/releases)

## Distribution et vérification

Chaque push réussi sur `main` publie une préversion immuable `main-<SHA du commit>`. Un tag protégé `vX.Y.Z` sur `main` publie une version numérotée. Les deux chaînes compilent nativement pour Windows 11 x64, macOS 15 Intel et Apple Silicon, ainsi qu'Ubuntu 24.04 x64. Elles publient un `.exe`, deux bundles macOS `.app` dans des archives `.tar.gz`, un `.deb`, une archive Linux portable, `SHA256SUMS`, un SBOM CycloneDX des dépendances et des attestations GitHub.

**L'exécutable Windows ne porte pas de signature Authenticode. L'application macOS possède une signature ad hoc complète du bundle, mais aucun certificat Apple Developer ID ni notarisation.** La signature ad hoc vérifie l'intégrité interne du bundle ; elle n'identifie aucun éditeur et ne rend pas l'application fiable pour Gatekeeper. L'attestation GitHub établit la provenance du build, sans constituer une approbation par le système d'exploitation. Ces limites valent aussi pour les versions numérotées.

Téléchargez le paquet adapté à votre architecture depuis [Releases](https://github.com/crdffrance/KyberVault/releases). Comparez son empreinte SHA-256 avec `SHA256SUMS` et vérifiez l'attestation :

```sh
shasum -a 256 KyberVault-*.tar.gz
gh attestation verify KyberVault-*.tar.gz --repo crdffrance/KyberVault
```

Indiquez le nom exact du fichier téléchargé si plusieurs archives se trouvent dans le même dossier. Sous Windows, utilisez `Get-FileHash FICHIER -Algorithm SHA256` dans PowerShell. [Le guide GitHub](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) précise ce que garantit l'attestation.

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
bash packaging/build.sh v0.1.0
```

Le résultat est dans `dist/`. Sous macOS, le script signe le `.app` complet de manière ad hoc puis exécute `codesign --verify --deep --strict` ; il ne soumet rien à Apple. La CI vérifie les paquets sur chaque PR. La revue des dépendances bloque les PR qui introduisent des vulnérabilités connues de gravité modérée ou supérieure. Le job Linux exécute aussi `govulncheck` et le détecteur de concurrence. Une tâche hebdomadaire teste par fuzzing les chemins d'archive et les en-têtes OpenPGP.

Avant de compter sur un coffre, sauvegardez séparément la clé privée et sa phrase, puis testez une restauration complète. Gardez les fichiers originaux jusqu'à confirmation de leur récupération.
