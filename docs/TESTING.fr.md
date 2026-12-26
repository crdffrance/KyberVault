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
| Flux DEFLATE dans les six combinaisons de protection, avec arrondi de taille | `TestCompressedArchiveModes` chiffre, inspecte, restaure et compare les octets dans chaque mode. |
| Texte chiffré fractionné, avec et sans correction | `TestSplitRecoveryRepairsTwoShardsAndRejectsThree` restaure après l’altération d’un ou deux fragments, puis rejette trois fragments altérés dans une bande sans publier de sortie ; `TestSplitMissingPartAndRecoveryMetadataFailAtomically` rejette une partie absente ou un en-tête de correction altéré ; `TestSplitWithoutRecoveryAndSparseSize` vérifie la restauration fractionnée compressée et une source creuse de plus de 4 Gio. |
| Fichier-clé généré comme facteur supplémentaire | `TestKeyfileIsRequiredWithPassphraseAcrossModes` couvre les coffres à phrase standard, Parano et Ultra Parano ; un facteur absent ou incorrect doit échouer sans publier de résultat. |
| Options d’archive dans l’interface | Les tests de l’interface contrôlent la reconnaissance des dossiers de parties, les suffixes, les combinaisons d’options et la demande de fichier-clé à la restauration. |
| Fichier de correction après échange du nom du dossier de parties | `TestRecoverySidecarStaysWithPinnedPartsDirectory` vérifie que les données de réparation viennent du même dossier épinglé que les parties. |
| Nettoyage des secrets après échec ou annulation | `TestFailedRestoreClearsEnteredPassphrases` vérifie les deux champs après un déchiffrement échoué ; `TestOperationCleanupRunsOnFailureAndCancellation` exerce les rappels de fin ; `TestCanceledParanoDialogDiscardsGeneratedPhrase` vérifie l’abandon d’une fenêtre. |
| Passage du paquet Debian | `TestDebianInstallerChecksPrivateCopyBeforeInvokingPackageManager` vérifie qu’un paquet changé n’atteint pas un installateur factice et que la copie privée est supprimée. Il ne lance ni `pkexec` ni `dpkg`. |

## Contrôles de la v0.1.4

- `TestReleasedVaultCompatibility` restaure 14 coffres synthétiques figés issus des six alphas, des deux bêtas et des stables v0.1.1 à v0.1.3. Les six combinaisons de protection et de cascade sont représentées. Les identités et fichiers-clés dans `internal/vault/testdata/compat` sont des données de test publiques, à ne jamais réutiliser.
- `TestDestinationSpace*` vérifie les calculs pour 400 Gio, les dépassements de capacité, les statistiques indisponibles, le manque de place avant ou pendant la restauration, les volumes compressés, la correction et le nettoyage du dossier temporaire.
- Les tests des boutons **Copier** utilisent une horloge simulée pour vérifier l’expiration à 30 secondes, les copies successives et le respect d’un texte de remplacement. Les noms aléatoires sont testés avec le changement de langue, les suffixes et la personnalisation du nom.
- Les tests de l’interface couvrent le bilan, les raccourcis, les préférences et la confidentialité des notifications, les transitions de progression et la correspondance entre l’aperçu et le JSON exporté. Il reste à observer les notifications et les indicateurs natifs sur de vrais bureaux.

D’autres tests couvrent la sélection des modes dans l’interface et la reconnaissance des coffres, les échecs de signature détachée, les entrées TAR dangereuses, les étiquettes d’authentification finales altérées, les profils OpenPGP, les signatures de mise à jour et les calculs de progression. Ces régressions vérifient les cas spécifiés ; elles ne prouvent pas que toute entrée ou condition système possible est sûre.

La CI Linux exécute aussi `TestLargeVaultRoundTrip`. Elle chiffre puis restaure réellement 5 Gio et 137 octets en Ultra Parano avec compression et arrondi de taille, puis compare les empreintes SHA-256 des fichiers. Pour reproduire cet essai sur un volume disposant d’au moins 6 Gio libres sous Linux ou macOS, lancez `KYBERVAULT_LARGE_TEST=1 go test -count=1 -run '^TestLargeVaultRoundTrip$' ./internal/vault`. Les contrôles à 400 Gio portent sur les calculs. L’incident signalé à cette taille reste à reproduire avec le message exact et l’espace disponible.

`TestReleaseListPaginatesBeyondFormerTotalSizeLimit` fournit une liste de releases semblable à celle de GitHub, plus grande que l’ancienne limite totale de 128 Kio. Il vérifie que le vérificateur lit la page suivante au lieu d’échouer avant le contrôle du manifeste. D’autres tests vérifient les manifestes signés, l’ordre des canaux de publication et la détection des paquets de mise à jour modifiés.

## Exécution locale

Installez Go 1.27.5 et les [prérequis Fyne](https://docs.fyne.io/started/quick/) de votre plateforme. À la racine du dépôt :

```sh
go vet -mod=readonly -trimpath ./...
go test -mod=readonly -trimpath -count=1 ./...
```

Sous Linux, exécutez le détecteur de concurrence comme en CI :

```sh
go test -mod=readonly -race -count=1 ./...
```

Les images de documentation sont produites par un test Fyne sans écran, avec des fichiers et une clé publique d’exemple. Les seize captures affichent `v0.1.4` avec des mesures simulées pour le bilan et un exemple de diagnostic. Régénérez-les avec cette commande.

```sh
KYBERVAULT_SCREENSHOT_DIR=/tmp/kybervault-screenshots go test -mod=readonly -tags docscreenshot ./cmd/kybervault -run '^TestDocumentationScreenshots$' -count=1
```

La CI joint l’artefact `documentation-screenshots` aux pull requests. Vérifiez visuellement les images avant de les committer dans `docs/screenshots/`.

Les alertes de confiance du système, la politique Gatekeeper de macOS, l’autorisation et l’installation réelles sous polkit/Debian, les droits d’installation et les interactions humaines nécessitent toujours des essais sur chaque plateforme. [Guide des builds et releases](../packaging/README.fr.md)
