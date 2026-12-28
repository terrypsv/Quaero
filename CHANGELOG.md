# Journal des versions

## 0.5.0 - 2026-12-28

Cette version trouve les outils de référence au lieu de leurs homonymes, trie et
suit les constats d'un audit, et ne laisse plus un dépôt tiers influencer sa
propre analyse.

### Ajouté

- **Rapports.** Enregistrés au choix sur la machine, rouverts sans réseau,
  importés par un fichier ou un glisser-déposer, exportés en Markdown.
- **Tri.** Chaque constat se marque confirmé, faux positif ou signalé, et la
  décision revient à l'analyse suivante. Les constats des tests, des exemples et
  du code tiers se rangent à part. Aucun modèle de langage n'intervient.
- **Suivi.** Ce qui est corrigé et ce qui est nouveau depuis l'analyse
  précédente du même dépôt.
- **Correction.** Chaque constat dit comment le corriger, avec la version à
  prendre et la commande pour une dépendance.
- **Go en profondeur.** govulncheck passe pour Linux, macOS et Windows, dans
  chaque module du dépôt. Une dépendance que rien n'importe se range à part.
- **Moteurs visibles.** Version, durée et fichiers lus par chaque moteur, dans la
  page, l'export et la console.
- `-untrusted` traite un dossier local comme un dépôt tiers.
- `-save-token -` lit le jeton sur l'entrée standard, hors de l'historique du
  terminal.
- Installeurs `installer.ps1` et `installer.sh`.

### Modifié

- **La recherche demande aussi le sujet seul.** gitleaks ne se dit pas
  « scanner » et restait introuvable. Un dépôt hors sujet ou sous dix étoiles
  recule, les formes d'un même mot se valent.
- `-audit` choisit les mêmes dépôts que l'interface, dans le même ordre. Il coûte
  jusqu'à cinq requêtes au lieu d'une, et `-audit-limit` va jusqu'à 1000.
- La gravité d'une vulnérabilité publiée suit sa note CVSS. Un même constat peut
  donc changer de gravité par rapport à un ancien rapport.
- L'interface s'ouvre sous `http://quaero.localhost:7777`.
- `-version` affiche « Quaero 0.5.0 par Terry PASSAVE ».

### Corrigé

- Quaero démarre quand Windows réserve son port, et n'accuse plus un autre Quaero.
- gosec passait pour satisfait d'un code qu'il n'avait pas pu lire. Les fichiers
  que semgrep et gosec n'ont pas lus sont maintenant comptés et nommés.
- Le lieu d'une faille de dépendance est la ligne du dépôt qui l'appelle, et non
  un fichier de la dépendance.
- Un échec de semgrep donne sa raison.
- Un fichier de configuration illisible est signalé au lieu d'être ignoré.
- Un long chemin ne fait plus déborder la page sur un écran étroit.

### Sécurité

- **Le jeton GitHub quitte le fichier en clair** pour le Gestionnaire
  d'identifiants de Windows, le Trousseau de macOS ou le coffre du bureau sous
  Linux. L'ancien fichier est effacé au premier démarrage. Une version
  antérieure ne trouvera plus ce jeton.
- **Un dépôt tiers ne choisit plus ce que l'audit ne voit pas.** Ses annotations
  et ses fichiers d'exclusion sont ignorés, et le rapport le dit.
- Le clone d'un dépôt tiers est borné en taille et en durée. Ses liens
  symboliques deviennent de simples fichiers, et git 2.39.1 est exigé.
- Les modules Go manquants viennent du seul proxy officiel, et aucun jeton n'est
  transmis aux moteurs.
- Les noms venus d'un dépôt ne pilotent plus le terminal.
- Go 1.27.5 corrige des failles de la bibliothèque standard appelées par Quaero.
- Chaque changement passe govulncheck, staticcheck et gosec, pour les trois
  systèmes.

## 0.4.0 et avant

Voir les [publications](https://github.com/terrypsv/Quaero/releases).
