# Construction et publication

[English](README.md) · [Guide du projet](../README.fr.md) · [GitHub Actions](https://github.com/crdffrance/KyberVault/actions)

## Construire les paquets

La CI compile et teste les paquets destinés à Windows 11 x64, macOS 15 et ultérieur sur Intel et Apple Silicon, et Ubuntu 24.04 x64. Les compilations de pull request et de `main` portent `main-<SHA complet du commit>` dans le nom des fichiers et la version de l’application. Les métadonnées des paquets natifs utilisent `0.0.0` pour ces préversions.

Pour produire les mêmes paquets en local, installer Go 1.27.4 et la chaîne C de Fyne pour le système cible, puis lancer cette commande depuis la racine du dépôt. [Prérequis de Fyne](https://docs.fyne.io/started/quick/)

```sh
bash packaging/build.sh v0.0.0
```

Sous Windows, utiliser le Bash de MSYS2 UCRT64 avec `mingw-w64-ucrt-x86_64-gcc` et `mingw-w64-ucrt-x86_64-binutils` et rendre Go accessible sur le `PATH`.

Le dossier `dist/` contient un `.exe` sous Windows, une application `.app` dans une archive `.tar.gz` sous macOS, ou un `.deb` et une archive portable `.tar.gz` sous Linux. Pour une version stable, la chaîne de publication signe le `.exe` et transforme chaque `.app` en `.dmg` signé et notarisé.

## Préversions automatiques de main

Chaque push sur `main` lance les quatre compilations natives de la CI. Après validation de tous les contrôles, le même workflow publie une préversion GitHub étiquetée `main-<SHA complet du commit>` avec les paquets testés, `SHA256SUMS` et des attestations de provenance signées par GitHub. Il vérifie la liste complète des fichiers et chaque empreinte SHA-256 téléversée avant publication. Les releases publiées sont immuables dans les réglages du dépôt.

Ces paquets de développement ne possèdent **pas** de signature Windows Authenticode ou Apple Developer ID. Ils sont marqués comme préversions et les fichiers macOS portent `unsigned` dans leur nom. Un tag protégé `vX.Y.Z` produit une version stable signée et notarisée une fois les identifiants de signature configurés. [Préversions](https://github.com/crdffrance/KyberVault/releases)

Pour vérifier un paquet de développement téléchargé, exécuter `sha256sum --check SHA256SUMS` et `gh attestation verify FICHIER --repo crdffrance/KyberVault --signer-workflow crdffrance/KyberVault/.github/workflows/ci.yml --source-ref refs/heads/main`.

## Publier une version

Après avoir configuré les environnements de signature ci-dessous, pousser un tag protégé `vX.Y.Z` sur un commit validé de `main`. Pour publier `v1.2.3` depuis l’état actuel de `origin/main`, exécuter ces commandes avec un compte habilité à publier.

```sh
git fetch origin main
git tag -a v1.2.3 origin/main -m 'KyberVault v1.2.3'
git push origin refs/tags/v1.2.3
```

Le workflow **Signed release** vérifie les paramètres de signature avant de compiler les paquets natifs. Il publie une fois les signatures et la notarisation vérifiées, les attestations créées et les sommes SHA-256 des fichiers téléversés contrôlées. Pour le redémarrer sur un tag existant qui contient ce workflow, exécuter `gh workflow run release.yml --ref v1.2.3`. [Référence GitHub CLI](https://cli.github.com/manual/gh_workflow_run)

## Réglages du dépôt

- Protéger `main` et rendre les quatre vérifications CI obligatoires. Activer l’immuabilité des releases. Activer deux rulesets de dépôt qui ciblent `v*`. Le premier réserve la création des tags aux responsables de publication. Le second interdit leur modification et leur suppression. Laisser la liste des exceptions de ce second ruleset vide.
- Créer les environnements GitHub `release-windows`, `release-macos` et `release`. Limiter chacun aux tags `v*`. Les workflows de pull request et de test utilisent un jeton de lecture et ne font appel à aucun de ces environnements.
- Avant de créer le tag `vX.Y.Z` à partir de `main`, vérifier la récupération d’un coffre sur les systèmes cibles et les contrôles d’interface qui nécessitent un poste de travail. Le workflow vérifie le tag protégé et l’appartenance du commit à l’historique de `main`, puis construit et teste les paquets sur des runners natifs.

## Signature Windows

Configurer Azure Artifact Signing avec un profil Public Trust. Pour l’application Microsoft Entra, autoriser le sujet OIDC `repo:crdffrance/KyberVault:environment:release-windows` et donner à cette identité le rôle **Artifact Signing Certificate Profile Signer** sur le profil utilisé. Stocker ces paramètres dans les variables de `release-windows`. [Configuration Azure Artifact Signing](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart)

| Variable | Valeur |
|---|---|
| `AZURE_CLIENT_ID` | ID de l’application Microsoft Entra |
| `AZURE_TENANT_ID` | ID du locataire Microsoft Entra |
| `AZURE_SUBSCRIPTION_ID` | ID de l’abonnement Azure |
| `AZURE_SIGNING_ENDPOINT` | URL régionale du compte Artifact Signing |
| `AZURE_SIGNING_ACCOUNT` | Nom du compte Artifact Signing |
| `AZURE_SIGNING_PROFILE` | Nom du profil de certificat Public Trust |

Le workflow vérifie ensuite la signature Authenticode et la présence du certificat d’horodatage. [Intégration GitHub et OIDC](https://github.com/Azure/artifact-signing-action)

## Signature macOS

Obtenir un certificat Developer ID Application et une clé API App Store Connect par équipe utilisable avec la notarisation. Configurer `release-macos` avec les variables et secrets suivants. [Certificats Developer ID](https://developer.apple.com/developer-id/)

| Type | Nom | Valeur |
|---|---|---|
| Secret | `APPLE_CERT_P12_BASE64` | Export `.p12` du certificat et de la clé privée, encodé en Base64 sur une ligne |
| Secret | `APPLE_CERT_PASSWORD` | Mot de passe du fichier `.p12` |
| Variable | `APPLE_SIGN_IDENTITY` | Empreinte SHA-1 du certificat Developer ID Application affichée par `security find-identity -v -p codesigning` |
| Secret | `APPLE_NOTARY_KEY_BASE64` | Clé App Store Connect `.p8`, encodée en Base64 sur une ligne |
| Variable | `APPLE_NOTARY_KEY_ID` | Identifiant de la clé App Store Connect |
| Variable | `APPLE_NOTARY_ISSUER_ID` | Identifiant de l’émetteur App Store Connect |

Le trousseau temporaire sert à signer l’application avec le Hardened Runtime et à signer le DMG. Le workflow vérifie ensuite le ticket de notarisation agrafé au DMG et l’évaluation Gatekeeper. [Notarisation Apple](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution)

## Vérification d’une version

Le workflow génère `SHA256SUMS` et les attestations de provenance signées par GitHub pour tous les fichiers, y compris les deux paquets Linux. Il compare les empreintes SHA-256 calculées par GitHub à celles des fichiers locaux avant de publier le brouillon. Une relance peut reprendre l’envoi de ces mêmes fichiers tant que la version est en brouillon. Une version publiée se remplace par un nouveau tag de version. [Attestations de provenance GitHub](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)

```sh
sha256sum --check SHA256SUMS
gh attestation verify KyberVault-vX.Y.Z-linux-amd64.deb --repo crdffrance/KyberVault \
  --signer-workflow crdffrance/KyberVault/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
```
