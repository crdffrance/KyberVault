# Revue de sécurité — 5 décembre 2026

[English](SECURITY_REVIEW_2026-12-05.md) · [Livre blanc de sécurité](SECURITY_WHITEPAPER.fr.md)

**Source examinée :** `a891fc5411dbbbe05948e0c59b4dfc37ae58a795`, avant les durcissements joints à ce rapport. **Périmètre :** application, chiffrement et clés, formats d'archive et de correction, secrets dans l'interface, mises à jour, compilation et publication. **Méthode :** inspection du code source uniquement. L'hôte d'audit ne pouvait pas réunir tous les contrôles requis pour les essais isolés ; aucun build, test, binaire ni réglage GitHub actif n'a servi de preuve d'audit. Les tests de développement ultérieurs sont indiqués séparément. Cette revue n'est ni un audit externe indépendant ni une preuve de sécurité parfaite.

## Résultat

La revue a cartographié **32 chemins de sécurité** : 29 couverts par lecture du code, deux hypothèses revues indépendamment mais à valider en milieu isolé, un chemin bloqué par les réglages GitHub extérieurs au dépôt et aucun reporté. Une critique finale distincte n'a pas trouvé d'autre chemin. **Zéro vulnérabilité cryptographique exploitable a été confirmée.** Cela signifie qu'aucun effet n'a été reproduit dans cette revue de source ; cela ne signifie pas que le logiciel est exempt de défauts.

Le code présente plusieurs contrôles utiles : destinataires age hybrides ML-KEM-768/X25519 dans le mode à clé, coût scrypt borné dans le mode phrase, finalisation authentifiée d'age, OpenPGP et Ascon, limites des parties et de leur correction, confinement des chemins et types TAR, publication exclusive après déchiffrement et contrôle de toute signature requise, ainsi que manifestes de mise à jour signés avec contrôle de taille et d'empreinte. L'ancien défaut de changement de langue qui supprimait des options de sécurité est corrigé dans la source revue et possède un test de régression.

## Questions ouvertes

| Piste | Source | Preuve décisive manquante |
| --- | --- | --- |
| Coût du devinage d'une phrase faible dans une cascade à phrase seule | `internal/vault/keys.go:115-127`, `internal/vault/vault.go:194,203`, `internal/parano/openpgp.go:123`, `internal/ultra/envelope.go:252` | La même phrase protège chaque couche et la couche externe est vérifiée d'abord. Les seuls paramètres du code ne prouvent pas qu'un essai externe coûte moins cher que scrypt sur un matériel d'attaque. Il faut une comparaison isolée sur de petits coffres factices. |
| Chemin du paquet Debian après vérification | `internal/update/update.go:487-501`, `internal/update/install.go:20-43` dans le commit examiné | L'ancien assistant fermait le fichier vérifié avant de transmettre son chemin utilisateur à `dpkg` privilégié. Une fixture isolée et l'observation d'une vraie politique polkit sont nécessaires pour établir une exploitation. Le correctif joint supprime préventivement ce passage du chemin. |

Il s'agit d'**hypothèses non confirmées**, sans sévérité attribuée. L'audit de source ne pouvait pas établir les réglages GitHub actifs. Un contrôle GitHub séparé, en lecture seule le 5 décembre, a constaté des règles actives pour `main`, les tags `v*` et `main-*` ; `main` exige une pull request, les contrôles CI natifs et CodeQL, et la modification ou suppression des tags est interdite. Le jeton des workflows est en lecture seule par défaut et l'épinglage des actions par SHA est exigé. Le secret `UPDATE_SIGNING_SEED` existe, mais sa valeur, sa garde et les pratiques de rotation ne sont pas observables. Une règle distincte réserve la création des tags à un compte autorisé.

## Durcissements après le commit examiné

- Les champs secrets sont vidés après succès, échec et annulation ; une phrase Parano abandonnée est écartée. Les buffers modifiables du fichier-clé et de la graine de signature sont effacés lorsque c'est possible. Linux demande l'interdiction des core dumps et du dump ordinaire du processus ; macOS demande l'interdiction des core dumps. Les copies de chaînes Go/Fyne, le presse-papiers, le swap et l'accès mémoire privilégié échappent à tout effacement garanti.
- Le fichier de correction est ouvert relativement au dossier de parties déjà épinglé. Un test déterministe échange le nom du dossier et vérifie que la correction emploie les parties et le fichier de correction d'origine.
- Le processus Debian privilégié reçoit un nombre borné d'octets sur son entrée standard, crée une copie privée appartenant à root, contrôle sa taille et son SHA-256 signés, puis lance `dpkg`. Un test Linux emploie un installateur factice et rejette un paquet modifié ; un essai réel sous polkit reste nécessaire.
- La fenêtre d'importation des clés demande maintenant de comparer l'empreinte par un autre canal fiable. Le [livre blanc](SECURITY_WHITEPAPER.fr.md) expose en français et en anglais les limites cryptographiques et mémoire.

**Vérification de développement :** la suite complète des tests Go et `go vet ./...` ont réussi sous macOS après ces changements ; les tests du module de mise à jour compilent pour Linux et Windows. Le chemin privilégié Debian n'a pas été exercé avec les vrais polkit et `dpkg`. La CI native doit tester la branche sous Windows, macOS et Linux, y compris le test Linux avec installateur factice et le détecteur de courses. Il faut consulter son résultat réel avant d'utiliser un paquet publié.

Le signalement historique d'un échec lors du déchiffrement de 400 Gio ne contient pas l'erreur exacte. La lecture de source a montré une restauration en flux et une publication atomique, sans établir la cause de cet échec. La restauration exige toujours environ la taille du contenu en espace libre sur le volume de destination.
