# Revue de sécurité de KyberVault v0.1.3

[English](SECURITY_REVIEW_V0.1.3.md) · [Livre blanc de sécurité](SECURITY_WHITEPAPER.fr.md)

La revue est partie du commit `e2a13523f68842013372195bf0d414eed83ef7f4` (v0.1.2). Elle a couvert la sélection des fichiers et la saisie des secrets, le chiffrement, la restauration TAR, la récupération, la publication locale, les mises à jour signées et la chaîne GitHub. Les relecteurs ont suivi les entrées non fiables jusqu’aux contrôles qui les traitent. Les tests de développement utilisent des coffres et des clés de test.

| Périmètre | Corrections dans v0.1.3 |
| --- | --- |
| Mises à jour | L’installateur portable vérifie la taille et le SHA-256 de la copie qu’il utilise. Il conserve l’ancienne installation si le retour arrière échoue. Alpha et Bêta consultent directement la dernière version stable. Une release numérotée exige un manifeste signé. |
| Fichiers temporaires | Sous macOS, les autorisations étendues héritées sont retirées du dossier temporaire. Sous Windows, l’installateur et les coffres utilisent une liste d’accès protégée. L’application refuse les volumes sur lesquels elle ne peut pas créer de dossier privé. |
| Restauration et signatures | Les chemins TAR sont limités à 4 096 octets et 256 composants avant le contrôle des dossiers parents. L’inspection et la vérification cryptographique utilisent le même flux ouvert. La restauration libère ses ressources en cas d’échec. La création vérifie la taille décompressée avant de publier un coffre compressé. |
| Mémoire | Les tampons de copie TAR sont effacés après chaque fichier, y compris si la copie échoue. Les tampons protégés occupent des pages dédiées. L’encodage de la graine de signature reste dans un tampon effaçable. Les champs secrets sont remasqués à la réinitialisation. |

La revue cryptographique a examiné les destinataires hybrides ML-KEM-768/X25519 d’age et le mode scrypt, OpenPGP AES-256-GCM avec Argon2id, l’authentification des trames Ascon-128a, la dérivation par fichier-clé et les signatures ML-DSA-65. Elle a aussi vérifié l’ordre des contrôles avant la publication du contenu restauré. L’examen du code n’a pas révélé de contournement de l’authentification dans les chemins cryptographiques évalués. Les formats existants restent pris en charge dans les limites de chemins indiquées ci-dessus.

Le coût effectif d’une tentative sur une phrase faible réutilisée par les différentes couches reste à mesurer. Le système peut refuser le verrouillage mémoire et les dépendances peuvent conserver des copies. Le flux polkit réel, les supports réseau ou amovibles, les modifications concurrentes par un autre utilisateur dans la destination et la garde de la clé de signature demandent des vérifications propres à l’environnement. L’erreur d’origine reste nécessaire pour expliquer l’échec signalé sur le coffre de 400 Go. Les résultats s’appuient sur la revue de source et les tests automatisés. Un audit cryptographique externe reste à réaliser.
