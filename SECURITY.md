# Security policy

[Security white paper](docs/SECURITY_WHITEPAPER.md) · [Français](#politique-de-sécurité)

## Report a vulnerability

Please use [GitHub private vulnerability reporting](https://github.com/crdffrance/KyberVault/security/advisories/new) for a suspected vulnerability. Include the affected version, a minimal reproduction, the impact, and any suggested mitigation. Please avoid public issues or pull requests until a fix is available. Maintainers can coordinate disclosure through a GitHub Security Advisory.

For a release download, verify `SHA256SUMS` and its [GitHub provenance attestation](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations). A provenance attestation identifies the source workflow and commit; it is not an operating-system code-signing certificate. All current releases, including `vX.Y.Z` releases, lack trusted Windows and Apple developer signatures. macOS bundles have ad-hoc signatures but are not notarized. The cryptographic implementation has not received an independent external audit. The [security white paper](docs/SECURITY_WHITEPAPER.md) describes the design, source-review evidence, memory limits, and open validation work.

## Politique de sécurité

Pour signaler une vulnérabilité présumée, utilisez le [signalement privé de GitHub](https://github.com/crdffrance/KyberVault/security/advisories/new). Indiquez la version concernée, une reproduction minimale, l’impact et toute mesure de réduction du risque. Évitez les issues et pull requests publiques avant la disponibilité d’un correctif. Les mainteneurs peuvent coordonner la divulgation au moyen d’un avis de sécurité GitHub.

Pour un fichier téléchargé, vérifiez `SHA256SUMS` et son [attestation de provenance GitHub](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations). L’attestation identifie le workflow et le commit d’origine ; elle ne remplace pas une signature de code du système d’exploitation. Toutes les versions actuelles, y compris les versions `vX.Y.Z`, sont dépourvues de signature d'éditeur Windows ou Apple reconnue. Les bundles macOS ont une signature ad hoc, mais ne sont pas notarisés. La mise en œuvre cryptographique n'a pas fait l'objet d'un audit externe indépendant. Le [livre blanc de sécurité](docs/SECURITY_WHITEPAPER.fr.md) décrit la conception, les preuves tirées de la revue de source, les limites de la mémoire et les vérifications restantes.
