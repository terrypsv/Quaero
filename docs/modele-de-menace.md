# Modèle de menace de Quaero

Par Terry PASSAVE. Ce document dit ce que Quaero protège, contre qui, par quel
moyen, et ce qu'il ne couvre pas. Chaque parade nomme le test qui la vérifie, et
un test s'assure que ces noms existent.

Il se relit à chaque nouvelle surface, une option qui lit un fichier, une route
de l'interface, un moteur, un format importé ou exporté.

## Ce qui est protégé

| Bien | Où il se trouve | Ce que coûterait sa perte |
|------|-----------------|---------------------------|
| Jeton GitHub | coffre du système, ou `~/.quaero/config.json` sans coffre | accès aux dépôts que le jeton peut lire |
| Fichiers du poste | tout ce que le compte peut lire | fuite de documents, de clés, de code privé |
| Rapports et brouillons | `~/.quaero/rapports`, fichiers exportés | failles non corrigées rendues publiques |
| Exactitude du verdict | rapport d'audit | un dépôt dangereux présenté comme sain |
| Réputation de l'utilisateur | signalements envoyés aux mainteneurs | signalement faux, ou fait en public |

## Qui attaque

- **Un dépôt hostile.** Il choisit ses fichiers, ses noms, ses dépendances et ses
  annotations. C'est l'adversaire principal, puisque Quaero va le chercher.
- **Une page web** ouverte dans le même navigateur, qui vise le port local.
- **Un rapport piégé**, reçu d'un tiers puis importé.
- **Un autre programme du poste**, qui écoute sur un port voisin.
- **Un paquet compromis** parmi les moteurs que l'utilisateur installe.
- **Un faux binaire**, présenté comme une version de Quaero.

Un attaquant qui agit déjà sous le compte de l'utilisateur n'est pas traité. Il
lit les mêmes fichiers et peut remplacer le binaire.

## Clone d'un dépôt

| Menace | Parade | Test |
|--------|--------|------|
| Hook, sous-module ou filtre qui s'exécute | réglages imposés à git, HTTPS seulement | `TestCloneArgs` |
| Adresse qui mène ailleurs ou passe une option à git | référence réduite à `owner/nom` | `FuzzParse` |
| Lien symbolique vers un fichier du poste | écrit comme un simple texte | `TestLienSymboliqueDuDepotNeutralise` |
| Dépôt qui remplit le disque | arrêt à 3 Gio ou 300 000 fichiers | `TestOverLimits`, `TestWatchCloneArretePourTaille` |
| Git vulnérable | version minimale exigée | `TestParseGitVersion` |
| Jeton envoyé sans besoin | clone anonyme d'abord, jeton seulement après un refus | `TestClonePublicSansJeton`, `TestClonePriveAvecJeton` |
| Jeton visible dans une erreur | masqué, sous sa forme encodée aussi | `TestJetonAbsentDesErreursDeClone`, `FuzzRedact` |

## Moteurs d'analyse

| Menace | Parade | Test |
|--------|--------|------|
| `go.mod` qui fait télécharger une autre chaîne Go, cgo, module venu d'un hôte choisi | environnement durci pour tout dépôt cloné | `TestEnvDurciImpose`, `TestHardenedEnvContenu` |
| Dépôt qui se cache de l'audit | annotations ignorées, fichiers d'exclusion retirés et nommés au rapport | `TestRemoveMuzzles`, `TestCompteDesAnnotations` |
| Moteur en panne pris pour un dépôt sain | code de sortie lu moteur par moteur, panne écrite au rapport | `TestAcceptRefuseUnePanneDeguisee`, `TestRunWithMoteurInterrompuNeParaitPasPropre` |
| Nouvelle version d'un moteur au format changé | essai hebdomadaire des vrais moteurs, sorties figées relues | `TestVraisMoteurs`, `TestSortiesFigees` |
| Sortie de moteur forgée par le code analysé | lecture tolérante, sans panique | `FuzzSemgrep`, `FuzzGosec`, `FuzzGovulncheck`, `FuzzOSV` |
| Analyse sans fin, processus oubliés | délai par moteur, arrêt de tout l'arbre | `TestRunToolInterrompuAuDelai`, `TestAnnulationArreteLArbre` |
| Commande proposée qui en cache une autre | noms, versions et chemins bornés aux signes sûrs | `FuzzUpgradeCommands` |

## Interface web locale

| Menace | Parade | Test |
|--------|--------|------|
| Page web qui atteint le port par DNS rebinding | en-tête `Host` contrôlé | `TestDNSRebindingRefuse` |
| Accès sans session | jeton de 256 bits exigé partout, comparé en temps constant | `TestSansSessionRefuse`, `TestSansJetonConfigureToutEstRefuse` |
| Cookie rejoué par un autre port local | l'API exige le jeton lui-même, en en-tête | `TestCookieSeulNOuvrePasLAPI` |
| Requête lancée depuis une autre page | origine contrôlée sur tout ce qui change un état | `TestAnalyseAutreOrigineRefusee` |
| Code d'un dépôt exécuté dans la page | échappement, puis politique de contenu qui n'admet que les scripts de Quaero, par empreinte | `TestPolitiqueSansCodeEnLigne` |
| Page mise dans un cadre | cadre refusé | `TestEnTetesDeSecurite` |
| Lien de session remis à un autre programme | le nom n'est utilisé que si Quaero y répond | `TestNomEvitePourUnAutreProgramme` |
| Dossier désigné sur un partage réseau, qui livrerait l'identité du compte | chemin réseau refusé avant tout accès | `TestParseTarget`, `FuzzParseTarget` |
| Fichiers du poste lus depuis le réseau avec `-addr 0.0.0.0` | dossiers locaux fermés dans ce mode | `TestDossierLocalRefuseSurToutesInterfaces` |

## Rapports, brouillons et terminal

| Menace | Parade | Test |
|--------|--------|------|
| Rapport importé géant ou malformé | taille, nombre de constats et contexte bornés | `TestContexteBorne`, `FuzzImport` |
| Rapport qui écrit hors de son dossier | noms de fichiers tirés et vérifiés | `TestNomsRefuses`, `TestRapportNomRefuse` |
| Balise ou lien actif dans le rapport exporté | champs neutralisés, code enfermé dans son bloc | `FuzzText` |
| Séquence de contrôle qui pilote le terminal | rendue inerte avant l'affichage | `TestPrintable`, `FuzzPrintable` |

## Jeton GitHub

| Menace | Parade | Test |
|--------|--------|------|
| Lecture du fichier par un autre compte | coffre du système, fichier réservé à son propriétaire à défaut | `TestJetonRangeDansLeCoffre`, `TestStoredTokenIsOwnerOnly` |
| Repli en clair passé sous silence | annoncé à l'utilisateur | `TestRepliAnnonce` |
| Jeton trop puissant | droits lus, avertissement | `TestPortees` |

Un jeton sans aucune permission suffit à la recherche.

## Usage détourné

Quaero pourrait servir à repérer des cibles. Ces choix le limitent.

- Il lit du code source. Il ne sonde, n'atteint ni n'exploite aucun système.
- L'utilisateur nomme chaque dépôt audité. Il n'y a pas d'audit en masse du code,
  `-audit` ne mesure que l'entretien des dépôts.
- Tout constat sort « à vérifier » et « non déclaré », jamais comme une faille
  établie. `TestParseGosec` et les cibles de fuzzing des moteurs le contrôlent.
- Le brouillon de signalement vise le formulaire privé du dépôt, et rien n'est
  envoyé par Quaero, `TestBrouillonDeSignalement`.

## Risques qui restent

| Risque | Conduite à tenir | Suivi |
|--------|------------------|-------|
| Les moteurs tournent avec les droits du compte. Une faille dans l'un d'eux, déclenchée par un dépôt hostile, donnerait ces droits | pour du code douteux, lancer Quaero dans une machine jetable | [issue 100](https://github.com/terrypsv/Quaero/issues/100) |
| Les moteurs s'installent dans leur dernière version, et semgrep télécharge ses règles à chaque analyse | Go vérifie ses modules par la base publique de sommes de contrôle, rien d'équivalent pour les règles | [issue 104](https://github.com/terrypsv/Quaero/issues/104) |
| Un binaire modifié ou venu d'ailleurs se lance si personne ne le vérifie | vérifier sa provenance comme le dit le README, ou installer depuis le code | accepté, les fichiers sont signés à partir de la 0.5.2 |
| Avec `-addr 0.0.0.0`, le jeton et les résultats passent en clair sur le réseau | rester sur la boucle locale | accepté, le terminal prévient |
| osv-scanner envoie le nom et la version des dépendances à OSV | analyser sans réseau un dépôt dont même cette liste est confidentielle | [issue 104](https://github.com/terrypsv/Quaero/issues/104) |
| Un dossier local s'analyse sans durcissement | ajouter `-untrusted` si le code vient d'ailleurs | accepté, c'est le code de l'utilisateur |
