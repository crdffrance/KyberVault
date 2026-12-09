# Livre blanc de sécurité de CRDF KyberVault

**État :** logiciel bêta. **Dernière revue de source :** 5 décembre 2026, commit `a891fc5411dbbbe05948e0c59b4dfc37ae58a795`. [English](SECURITY_WHITEPAPER.md) · [Politique de sécurité](../SECURITY.md) · [Tests](TESTING.fr.md)

[Revue de sécurité de v0.1.3](SECURITY_REVIEW_V0.1.3.fr.md)

Ce document décrit les garanties visées par KyberVault, leurs limites et les preuves actuellement disponibles. Il ne constitue ni une certification ni une promesse de sécurité parfaite. La revue citée a inspecté le code source ; aucun audit cryptographique externe et indépendant n'a encore été réalisé.

## Objectif et modèle de menace

KyberVault protège le contenu et l'arborescence des fichiers et dossiers contre une personne qui obtient un coffre sans disposer de tous ses identifiants. Il rejette un contenu chiffré modifié ou tronqué avant de publier les fichiers restaurés. Une signature facultative permet de vérifier qui a signé le coffre chiffré, si la clé publique du signataire est déjà fiable.

La machine locale, son système et la session utilisateur active sont considérés comme fiables. Un processus qui contrôle la même session, un administrateur, un logiciel malveillant, un débogueur privilégié, une chaîne de compilation ou de signature compromise, ou une clé publique substituée peuvent contourner des protections que le chiffrement des fichiers ne peut pas fournir. La taille du coffre, les noms externes, les dates, les parties fractionnées et l'activité de mise à jour peuvent rester visibles. KyberVault ne supprime pas sûrement les originaux, ne garantit pas la confidentialité du swap ou de l'hibernation et ne peut pas récupérer un coffre si tous les identifiants sont perdus.

## Construction cryptographique

| Protection | Identifiant et établissement de clé | Couches authentifiées |
| --- | --- | --- |
| Clé post-quantique | Destinataire age hybride ML-KEM-768 + X25519 | Flux age ChaCha20-Poly1305 |
| Phrase secrète | Destinataire age/scrypt, `logN=18` | Flux age ChaCha20-Poly1305 |
| L'un ou l'autre avec Parano | Même destinataire age et phrase du coffre | age, puis OpenPGP AES-256-GCM |
| L'un ou l'autre avec Ultra Parano | Même destinataire age et phrase du coffre | age, puis OpenPGP AES-256-GCM, puis Ascon-128a v1.2 |

age tire une nouvelle **clé de fichier de 128 bits** pour chaque coffre et l'enveloppe pour le destinataire choisi. Son contenu utilise un nouveau nonce et des blocs authentifiés ChaCha20-Poly1305 de 64 Kio. La clé dérivée de 256 bits du flux age ne transforme pas la clé de fichier aléatoire en clé de 256 bits. Voir la [spécification age](https://c2sp.org/age@v1.1.0) et la [documentation de ses destinataires hybrides](https://pkg.go.dev/filippo.io/age). ML-KEM est normalisé par la [norme NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) ; l'emploi d'un composant normalisé ne certifie pas l'application complète.

La protection par **phrase seule n'utilise aucune clé publique post-quantique**. Sa résistance dépend de l'entropie de la phrase. La phrase générée de dix mots tire chaque mot indépendamment dans une liste de 7 776 mots, soit environ 129 bits d'entropie si elle est correctement générée et conservée. Une phrase faible, réutilisée ou exposée peut être devinée hors ligne malgré scrypt, Parano ou Ultra Parano. Un fichier `.kvkey` aléatoire de 256 bits peut servir de second facteur avec la phrase seule. HMAC-SHA-256 combine son contenu exact et la phrase avant les couches ; les deux facteurs sont nécessaires à l'ouverture.

Parano emploie un profil OpenPGP RFC 9580 fixe : Argon2id à 64 Mio, trois passes et quatre voies, une clé de session AES-256-GCM aléatoire et des blocs authentifiés de 64 Kio. Ultra Parano ajoute une enveloppe Ascon et une trame finale authentifiée. L'Ascon-128a v1.2 utilisé ici n'est **pas** le format compatible octet pour octet avec [Ascon-AEAD128 de la norme NIST SP 800-232](https://csrc.nist.gov/pubs/sp/800/232/final). Cette troisième famille utilise une clé de 128 bits. Une cascade ajoute de la complexité et n'ajoute pas d'entropie à une phrase faible. Dans les cascades à phrase seule, la même phrase sert à age et aux dérivations externes ; le coût pratique d'un essai par la couche externe reste une question non résolue de la revue. Utilisez la phrase générée ou un fichier-clé et n'attribuez pas un gain chiffré de sécurité au seul nombre de couches.

## Intégrité de l'archive et restauration

KyberVault rassemble les fichiers ordinaires et dossiers dans un flux TAR, avec compression et arrondi de taille facultatifs. Les liens symboliques et fichiers spéciaux sont exclus. Les manifestes et tailles des coffres fractionnés sont bornés. Les données de réparation Reed–Solomon corrigent certains dommages, mais ne sont ni une signature ni une autorité sur le texte clair. Le chiffré réparé traverse toujours les couches authentifiées.

La restauration s'effectue dans un dossier temporaire privé sur le volume de destination. Les chemins dangereux, liens, types TAR non pris en charge, collisions, couches endommagées et signatures requises manquantes sont rejetés. Le nouveau dossier n'est publié qu'après vérification complète. Un arrêt brutal peut laisser un dossier temporaire privé. Une grande restauration exige environ la taille du contenu restauré en espace libre sur ce volume ; l'origine exacte de l'échec signalé sur 400 Gio reste inconnue sans le message d'erreur.

## Signatures et mises à jour

Un fichier `.sig` détaché signe une empreinte du coffre chiffré avec ML-DSA-65 et un contexte propre à KyberVault. ML-DSA est défini par [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). La clé publique du signataire et son empreinte doivent être vérifiées par un canal fiable indépendant. Si la signature attendue est supprimée, un coffre non signé ne peut pas prouver qu'un `.sig` existait auparavant. L'interface exige une confirmation explicite pour ouvrir un coffre non signé ; l'utilisateur doit se souvenir qu'il attendait une signature.

Le système de mises à jour épingle une autre clé publique ML-DSA-65. Il contrôle un manifeste signé, le canal et la version, le nom et la plateforme du paquet, puis sa taille et son SHA-256. Sous Debian, le processus privilégié copie le paquet depuis son entrée standard dans un dossier privé appartenant à root et vérifie cette copie avant que `dpkg` la lise. Cela supprime la réutilisation d'un chemin utilisateur mutable visible dans le code examiné. Il faut encore tester ce flux avec la politique polkit réelle d'un Linux pris en charge. La provenance GitHub et les sommes de contrôle aident à identifier une compilation, mais les binaires Windows et macOS n'ont pas de signature d'éditeur payante et les bundles macOS ne sont pas notarisés. [Distribution et installation](../packaging/README.md).

## Durée de vie des secrets et stockage local

Les champs de mot de passe sont vidés à la fermeture de leur fenêtre. Les champs de restauration sont maintenant vidés après succès, échec et annulation ; une phrase Parano générée est abandonnée lorsque la fenêtre est fermée ou que la tâche se termine. Les buffers modifiables du fichier-clé et de la graine de signature sont mis à zéro dans les limites de Go. Ultra Parano efface désormais chaque bloc de texte clair consommé et ses buffers en cas de succès, d’échec d’authentification ou d’annulation. Les buffers de trame et les copies temporaires de la phrase et de la clé Argon2id demandent un verrouillage mémoire sous Linux, macOS et Windows. Les copies modifiables de phrase et de clé des modes Parano, fichier-clé et sauvegarde de clé privée demandent la même protection. Si le système le refuse, le chiffrement continue et les buffers sont quand même effacés. Au démarrage, Linux demande l'interdiction des core dumps et du dump ordinaire du processus ; macOS demande l'interdiction des core dumps. Ces demandes sont faites au mieux. Windows ne dispose pas dans cette version d’un garde de processus global équivalent.

**Un effacement complet de la RAM n’est pas garanti.** Le système peut refuser le verrouillage mémoire. Les chaînes Go sont immuables ; les widgets Fyne, les bibliothèques cryptographiques, le ramasse-miettes, le presse-papiers, le swap et l'hibernation peuvent conserver des copies. Une phrase copiée explicitement peut rester dans l'historique du presse-papiers. Les limites du processus n'arrêtent pas un débogueur privilégié ou une session compromise. Conservez sauvegardes et fichiers-clés séparément ; protégez la session et utilisez le chiffrement du disque si l'exposition locale compte.

## Preuves et travaux restants

Une [revue standard de source uniquement](SECURITY_REVIEW_2026-12-05.fr.md) portant sur 32 chemins a classé 29 chemins couverts, deux hypothèses vérifiées indépendamment mais à valider en environnement isolé, et un chemin bloqué par les réglages GitHub extérieurs au dépôt. Un contrôle GitHub séparé en lecture seule a ensuite constaté des règles de branches et tags actives, sans pouvoir établir la garde de la clé de signature. La revue de source a confirmé **zéro** vulnérabilité cryptographique exploitable : aucun effet de ce type n'a été reproduit dans cette revue, ce qui ne signifie pas qu'il n'en existe pas. Les questions ouvertes portent sur le coût d'un essai d'une phrase faible en cascade et sur le comportement réel de l'ancien passage au paquet Debian sous polkit ; ce dernier a reçu une correction préventive après le commit examiné. L'ancien défaut de conservation des options après changement de langue est corrigé dans la source revue. La CI est configurée pour tester les scénarios de chiffrement sur Windows, macOS et Linux, le détecteur de courses sous Linux, les dépendances et vulnérabilités ; il faut consulter séparément le résultat de chaque commit.

Avant d'attribuer à une version stable une assurance indépendante, faites réaliser un audit externe du chiffrement et de son implémentation, validez le chemin privilégié Debian sur les Linux ciblés, vérifiez les protections réelles de `main` et des tags ainsi que la garde de la clé de signature, et testez de manière bornée la restauration de très grands coffres. Gardez les originaux jusqu'à la réussite d'une restauration complète depuis une sauvegarde.
