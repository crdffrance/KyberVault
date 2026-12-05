# Formats des options d’archive

[English](ARCHIVE_FORMAT.md) · [Français](ARCHIVE_FORMAT.fr.md)

Ce document décrit les enveloppes facultatives ajoutées après `v0.1.1-alpha.3`. Toutes les longueurs sont exprimées en octets. Les anciens coffres sans ces options conservent leurs couches age, OpenPGP et Ascon précédentes.

## Ordre de traitement

1. Si un fichier-clé généré est choisi, dériver une phrase effective et écrire un marqueur de huit octets avant l’enveloppe chiffrée.
2. Le contenu en clair est un flux TAR, éventuellement encapsulé dans zlib/DEFLATE. Le remplissage facultatif de zéros authentifiés suit le flux TAR ou zlib.
3. Chiffrer avec age. Parano ajoute OpenPGP autour d’age ; Ultra Parano ajoute Ascon autour d’OpenPGP.
4. Si le fractionnement est choisi, découper tout le flux chiffré en fichiers numérotés. La correction Reed–Solomon facultative porte sur ce flux chiffré.

La restauration inverse cet ordre. L’extraction TAR reste privée dans un dossier temporaire et n’est publiée qu’après validation des couches, de la correction et de toute signature détachée exigée.

## Marqueur et dérivation du fichier-clé

Un coffre avec fichier-clé commence par `89 4b 56 4b 46 30 30 31` (`0x89` suivi de `KVKF001`). Ce marqueur se trouve hors du chiffrement pour que l’interface puisse demander le second facteur. Il ne contient aucun secret.

Un fichier `.kvkey` généré contient exactement 40 octets : l’ASCII `KVKEY001`, puis 32 octets tirés par un générateur cryptographique. La phrase effective est l’encodage Base64 standard sans remplissage de :

```
HMAC-SHA256(secret_du_fichier_clé, "KyberVault keyfile+passphrase v1\0" || UTF8(phrase))
```

Cette phrase effective remplace la phrase saisie dans age scrypt et, selon le mode, dans les couches Parano et Ultra Parano. Leurs sels aléatoires indépendants restent dans leurs enveloppes normales. Le fichier-clé ne s’applique qu’à la protection par phrase seule ; il ne constitue pas un mécanisme de clé publique post-quantique. Un attaquant peut supprimer ou changer le marqueur et ainsi empêcher l’ouverture, mais les couches chiffrées rejettent une phrase effective incorrecte. Une signature détachée couvre aussi le marqueur.

## Contenu compressé

Dans le texte en clair d’age, le contenu compressé commence par `89 4b 56 5a 4c 49 42 01` (`0x89KVZLIB\x01`). Un flux zlib (RFC 1950, données DEFLATE selon RFC 1951) contenant toute l’archive TAR suit ce marqueur. L’éventuel remplissage de zéros suit le flux zlib. Les coffres sans compression commencent directement par TAR.

Le TAR décompressé et les octets qui le suivent sont contrôlés ; des octets supplémentaires non nuls sont rejetés. Pour limiter les bombes de décompression, la taille décodée ne peut pas dépasser le minimum entre 16 Tio et le maximum entre 1 Gio et `1024 × taille_chiffrée + 64 Mio`. Les contrôles d’authentification age et des couches externes s’achèvent toujours avant publication.

## Dossier de coffre fractionné

Un dossier `.kvparts` contient `manifest.json` et les parties numérotées `000001.part`, `000002.part`, etc. Le manifeste a la forme suivante :

```json
{"format":"kybervault-parts-v1","part_size":1073741824,"size":1234567890,"parts":[{"size":1073741824,"sha256":"64 caractères hexadécimaux minuscules"}]}
```

L’exemple omet les enregistrements suivants. La concaténation des parties dans l’ordre donne exactement le flux chiffré d’origine. Le manifeste contient l’empreinte SHA-256 et la taille de chaque partie. Une partie mesure entre 1 Mio et 4 Gio ; toutes sauf la dernière ont la taille déclarée dans `part_size` ; le nombre maximal est 10 000. Le manifeste est limité à 2 Mio. Il sert au transport et n’est pas authentifié en lui-même : le flux chiffré complet et le fichier `.sig` éventuel font autorité pour l’intégrité cryptographique. Ne modifiez pas le manifeste ni les noms des parties.

## Correction Reed–Solomon

Quand elle est activée, `recovery.bin` se trouve dans le dossier `.kvparts`. Son en-tête de 16 octets contient l’ASCII `KVFEC001` suivi de la taille totale du flux chiffré, représentée par un entier non signé de 64 bits en ordre gros boutiste.

Le flux chiffré est divisé en bandes de 2 Mio. Chaque bande contient 32 fragments de données de 65 536 octets ; la dernière bande est complétée par des zéros uniquement pour le calcul de la correction. Deux fragments de parité de 65 536 octets sont générés avec `reedsolomon.New(32, 2)` du paquet `github.com/klauspost/reedsolomon` v1.13.3. Chaque enregistrement de bande contient les 16 premiers octets de SHA-256 pour les 34 fragments complets, dans l’ordre données puis parité, suivis des deux fragments de parité. Il mesure donc 131 616 octets.

À la lecture, les fragments dont l’empreinte diffère sont traités comme effacés. Au plus deux effacements par bande peuvent être reconstruits, puis les 34 empreintes doivent toutes correspondre. La longueur originale du texte chiffré, sans zéros de complément, détermine la sortie. Cette correction répare des octets modifiés quand les parties conservent leur longueur ; elle ne reconstitue pas de grandes parties manquantes. Le fichier de correction et ses empreintes ne sont ni secrets ni authentifiés. Les octets chiffrés restaurés doivent encore passer toutes les balises d’authentification et la signature détachée éventuelle avant publication des fichiers en clair.

Pour un coffre fractionné, `vault.kvparts.sig` est voisin du dossier `vault.kvparts`. La signature porte sur SHA-512 des octets chiffrés concaténés, y compris le marqueur de fichier-clé éventuel, dans le format ML-DSA-65 existant de KyberVault. Elle ne couvre pas le manifeste de transport ni le fichier de correction. Ceux-ci peuvent affecter la disponibilité, mais ils ne peuvent pas changer le contenu en clair accepté sans produire aussi des octets chiffrés valides.
