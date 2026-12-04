# Tests automatisés

[English](TESTING.md) · [Français](TESTING.fr.md) · [Workflow CI](../.github/workflows/ci.yml)

Chaque pull request, push sur `main` et build de release numérotée exécute la suite de tests Go sans réutiliser les résultats en cache sur Windows x64, macOS Intel, macOS Apple Silicon et Linux x64. La publication dépend de la réussite des jobs natifs. Linux exécute également la suite avec le détecteur de concurrence. Un [workflow de fuzzing hebdomadaire](../.github/workflows/fuzz.yml) exerce les chemins d’archive et les en-têtes OpenPGP et Ultra Parano.

## Matrice de chiffrement et de restauration

| Scénario | Contrôle automatique |
|---|---|
| Phrase secrète ou clé post-quantique, chacune avec chiffrement standard, Parano et Ultra Parano : chiffrer → inspecter → déchiffrer | `TestEndToEndArchiveMatrix` compare toute l’arborescence restaurée et les octets des fichiers dans les six combinaisons. |
| Parano et Ultra Parano à phrase seule avec phrase incorrecte ou clé sélectionnée par erreur | `TestPassphraseCascadesRoundTripWithoutPrivateKey` exige qu’aucune sortie ne soit publiée après ces essais, puis restaure avec la phrase seule. |
| Dossiers mixtes, noms Unicode, fichiers et dossiers vides, binaires, droit d’exécution, arrondi de taille | La même matrice vérifie ces entrées dans chaque mode. |
| Mauvaise phrase du coffre, mauvaise phrase de la sauvegarde de clé et mauvaise clé privée | `TestEndToEndRejectsWrongCredentials` exige une erreur et aucune sortie restaurée, puis vérifie que les bons secrets fonctionnent toujours. |
| Chiffrement altéré au milieu ou prolongé en fin de fichier, annulation pendant la vérification, destination occupée | `TestEndToEndDecryptIsAtomic` exige une erreur, préserve la destination existante et vérifie l’absence de sortie temporaire. |
| Coffre Parano signé avec une clé de secours et un arrondi de taille | `TestEndToEndSignedParanoRecovery` restaure avec la clé de secours et la clé publique du signataire de confiance. |
| Étiquette finale Ultra Parano altérée | `TestUltraParanoRejectsTamperAtomically` impose un échec sans publier de résultat. Les tests de l’enveloppe rejettent aussi les mauvaises phrases, les blocs altérés, les troncatures et les octets ajoutés. |

D’autres tests couvrent la sélection des modes dans l’interface et la reconnaissance des coffres, les échecs de signature détachée, les entrées TAR dangereuses, les étiquettes d’authentification finales altérées, les profils OpenPGP, les signatures de mise à jour et les calculs de progression. Ces régressions vérifient les cas spécifiés ; elles ne prouvent pas que toute entrée ou condition système possible est sûre.

`TestReleaseListPaginatesBeyondFormerTotalSizeLimit` fournit une liste de releases semblable à celle de GitHub, plus grande que l’ancienne limite totale de 128 Kio. Il vérifie que le vérificateur lit la page suivante au lieu d’échouer avant le contrôle du manifeste. D’autres tests vérifient les manifestes signés, l’ordre des canaux de publication et la détection des paquets de mise à jour modifiés.

## Exécution locale

Installez Go 1.27.4 et les [prérequis Fyne](https://docs.fyne.io/started/quick/) de votre plateforme. À la racine du dépôt :

```sh
go vet -mod=readonly -trimpath ./...
go test -mod=readonly -trimpath -count=1 ./...
```

Sous Linux, exécutez le détecteur de concurrence comme en CI :

```sh
go test -mod=readonly -race -count=1 ./...
```

Les images de documentation sont produites par un test Fyne sans écran, avec des fichiers et une clé publique d’exemple. La mention `dev` dans les captures désigne le build depuis les sources ; les paquets publiés affichent leur véritable tag. Pour régénérer les dix captures :

```sh
KYBERVAULT_SCREENSHOT_DIR=/tmp/kybervault-screenshots go test -mod=readonly -tags docscreenshot ./cmd/kybervault -run '^TestDocumentationScreenshots$' -count=1
```

La CI joint l’artefact `documentation-screenshots` aux pull requests. Vérifiez visuellement les images avant de les committer dans `docs/screenshots/`.

Les alertes de confiance du système, la politique Gatekeeper de macOS, les droits d’installation et les interactions humaines nécessitent toujours des essais sur chaque plateforme. [Guide des builds et releases](../packaging/README.fr.md)
