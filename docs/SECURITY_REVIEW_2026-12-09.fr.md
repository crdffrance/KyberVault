# Revue du chiffrement et de la mémoire — 9 décembre 2026

[English](SECURITY_REVIEW_2026-12-09.md) · [Livre blanc de sécurité](SECURITY_WHITEPAPER.fr.md)

**Périmètre :** code des destinataires age et de scrypt, OpenPGP Parano, Ascon Ultra Parano, fichiers-clés, restauration et gardes mémoire du processus. Il s’agit d’une revue du code par le mainteneur accompagnée de tests automatisés, pas d’un audit cryptographique indépendant ni d’une preuve d’absence de vulnérabilités.

## Constats et corrections

- La couche age utilise des destinataires hybrides ML-KEM-768/X25519 en mode clé publique et scrypt en mode phrase. Le profil de l’enveloppe est vérifié au déchiffrement. Aucune rupture d’algorithme n’a été trouvée dans le code applicatif examiné ici.
- Parano fixe la suite OpenPGP et le coût Argon2id avant la dérivation, puis vérifie la balise d’authentification finale avant de publier les fichiers restaurés. Ultra Parano authentifie chaque trame et la trame finale vide. Une phrase unique sert toujours à plusieurs dérivations dans les cascades à phrase seule ; cette revue n’établit pas le coût réel d’un essai hors ligne.
- **Exposition mémoire corrigée :** Ultra Parano conservait le texte clair déjà consommé dans un buffer de lecture jusqu’au passage du ramasse-miettes et pouvait laisser du texte clair après une erreur. La lecture efface maintenant les octets consommés immédiatement et tout le buffer après succès, échec d’authentification ou annulation. L’écriture efface son buffer après chaque trame et lors de la fermeture ou de l’abandon.
- Ultra Parano demande au système de verrouiller ses buffers de texte clair et les copies temporaires de la phrase et de la clé Argon2id sous Linux, macOS et Windows. Parano verrouille ses copies modifiables de phrase et de clé de session ; la gestion des fichiers-clés et des sauvegardes de clé privée verrouille aussi ses buffers secrets modifiables. Ces buffers sont effacés en sortie. Un refus est toléré : c’est une protection de meilleur effort contre le swap, pas une garantie. Les protections Linux et macOS demandent toujours l’interdiction des core dumps ; Linux désactive aussi le dump ordinaire du processus.

## Vérification et limites

Les tests automatisés couvrent l’authentification des trames, les enveloppes altérées ou tronquées, les allers-retours, l’effacement des buffers et la restauration des coffres. La CI teste Windows, macOS et Linux nativement, avec détecteur de concurrence sous Linux, revue des dépendances et recherche de vulnérabilités. Vérifiez le résultat de la CI pour le tag publié avant de vous fier à ses paquets.

Go et Fyne peuvent conserver des chaînes immuables contenant la phrase, et les dépendances cryptographiques peuvent garder des copies internes de clés. Cette correction ne garantit pas l’effacement complet de la RAM et ne protège pas contre un accès privilégié à la mémoire du processus. La [revue précédente](SECURITY_REVIEW_2026-12-05.fr.md) et le [livre blanc](SECURITY_WHITEPAPER.fr.md) décrivent le modèle de menace et la question encore ouverte du coût d’essai des cascades à phrase.
