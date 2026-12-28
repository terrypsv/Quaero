# Signaler une faille de Quaero

Une faille se signale en privé, jamais dans une issue publique.

Ouvre le [formulaire de signalement](https://github.com/terrypsv/Quaero/security/advisories/new).
Seul Terry PASSAVE, l'auteur, le lit. Un compte GitHub suffit.

## Ce qui aide

- la version, donnée par `quaero -version`, et le système ;
- les étapes pour reproduire, avec un dépôt ou un rapport d'exemple si possible ;
- ce que la faille permet d'obtenir.

Retire du message tout jeton et toute donnée personnelle.

## Délais visés

Quaero est tenu par une seule personne. Une première réponse est visée sous sept
jours, et un correctif sous trente jours pour une faille grave. La faille est
rendue publique une fois la version corrigée publiée, avec le nom de la personne
qui l'a trouvée si elle le souhaite.

## Versions suivies

Seule la [dernière version publiée](https://github.com/terrypsv/Quaero/releases/latest)
reçoit des correctifs.

## Ce qui compte comme une faille

Le [modèle de menace](docs/modele-de-menace.md) dit ce que Quaero protège, et les
risques déjà connus. Contourner une de ses parades est une faille. Quelques
exemples :

- un dépôt analysé qui exécute du code, lit un fichier du poste ou se cache de
  l'audit ;
- une page web qui atteint l'interface locale ;
- un jeton GitHub qui sort de son coffre.

Une faille de semgrep, osv-scanner, govulncheck ou gosec se signale à leur projet.
Une faille trouvée par Quaero dans un autre dépôt se signale à ses mainteneurs.
