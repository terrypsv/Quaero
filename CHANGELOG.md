# Journal des versions

## Non publié

### Ajouté

- **En intégration continue.** `-scan-fail-on high` sort en 1 dès un constat grave,
  et en 2 si un moteur n'a pas tourné, pour qu'une analyse incomplète ne passe
  jamais pour un dépôt propre.
- **SARIF.** `-scan-sarif` écrit le rapport pour le code scanning de GitHub et les
  éditeurs, avec des empreintes stables et sans chemin de la machine.

### Sécurité

- **Binaires signés.** GitHub certifie de quel dépôt, de quel commit et de quel
  workflow vient chaque fichier publié, avec l'inventaire de ses composants. Le
  README donne la commande qui le vérifie.
- Le code se compile sans aucun droit d'écriture. Seule une étape qui n'exécute
  rien du dépôt signe et publie.
- Les binaires ne portent plus les chemins de la machine qui les a compilés.
  Recompiler le même commit avec la même version de Go donne le même fichier.

### Tests

- Six parcours utilisent l'interface dans un vrai navigateur, sous Linux, macOS et
  Windows, recherche, audit, annulation, import, relance et écran étroit.

## 0.5.1 - 2026-12-28

Correctifs de sécurité, à installer dès que possible.

### Sécurité

- **Chemins réseau.** L'audit d'un dossier refusait `\\serveur` et `//serveur`,
  mais pas `\/serveur` ni `/\serveur`, que Windows lit pareil. Une telle saisie
  aurait envoyé l'identité du compte à ce serveur.
- **Rapport Markdown.** Une barre oblique inverse ou un backtick seul, dans un
  champ venu du dépôt analysé, annulait la neutralisation des balises et des
  liens.
- **Interface.** La page n'exécute plus que ses propres scripts, reconnus à leur
  empreinte. Un texte de dépôt mal neutralisé resterait inerte.
- **Modèle de menace.** `docs/modele-de-menace.md` dit ce que Quaero protège, par
  quel moyen vérifié, et ce qu'il ne couvre pas.
- **Signalement.** `SECURITY.md` dit comment signaler une faille de Quaero en
  privé.

### Corrigé

- Un rapport importé qui ne nomme pas ses moteurs montre ses constats, au lieu
  d'en annoncer le nombre sans les afficher.
- Aucune commande de mise à jour n'est proposée sans version cible, ni pour un
  nom en `@` que PowerShell retirerait.
- Une version Python illisible passe avant toutes les autres, au lieu de donner
  un ordre qui se contredit.

### Tests

- Les quatre moteurs réels passent chaque semaine sur un dépôt aux failles
  connues, et leurs sorties, par version, sont relues par les tests ordinaires.
- Seize cibles de fuzzing couvrent ce qui vient de l'extérieur.
- Les six plateformes publiées sont testées, ARM compris.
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
