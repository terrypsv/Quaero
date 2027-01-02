<p align="center">
  <img src="assets/quaero.svg" alt="Quaero. Trouver un dépôt, savoir s'il tient, auditer son code." width="100%">
</p>

Quaero aide à choisir du code open source et à le rendre plus sûr. Tu décris
ce que tu cherches avec tes mots, il trouve les dépôts GitHub qui
correspondent et dit lesquels sont encore entretenus. Il peut ensuite analyser
le code d'un dépôt pour y repérer des failles, et préparer un signalement
privé pour ses mainteneurs.

<p align="center">
  <img src="assets/capture.png" alt="Quaero, la phrase « pot de miel ssh en python », ce qu'il en a compris et les dépôts classés." width="720">
</p>

## Ce qu'il fait

**Chercher.** Une phrase suffit, en français ou en anglais, par exemple « un
scanner de ports en go, encore maintenu ». Quaero la traduit en requête GitHub
et montre ce qu'il a compris, mot par mot.

**Juger.** Chaque dépôt reçoit un verdict, d'actif à archivé. Les étoiles
disent qu'un projet a été utile, pas qu'il l'est encore.

**Auditer.** Quaero passe le code au crible d'outils d'analyse reconnus
(semgrep, osv-scanner, govulncheck, gosec) et trie ce qu'ils trouvent. D'un
côté les failles possibles dans le code, de l'autre les dépendances à mettre à
jour.

**Signaler.** Pour une faille confirmée, il prépare un brouillon au format
GitHub Security Advisory. Il n'envoie rien. C'est toi qui vérifies, puis qui
l'envoies au mainteneur.

## Ses règles

- Il lit du code, il n'attaque rien. Aucun système en service n'est sondé.
- Une faille se confirme sur une copie installée chez soi, jamais chez
  quelqu'un d'autre.
- Elle se signale en privé, et rien n'est publié avant le correctif.
- Pas de scan de masse. Chaque cible est choisie à la main.
- Il n'écrit jamais dans un dépôt et ne transmet rien de ce qu'il analyse.

## Installer

L'installeur compile Quaero depuis le clone et place la commande `quaero` dans
le dossier `.local/bin` de ton profil, ou dans celui que donne la variable
`QUAERO_BIN`. Il ne demande jamais de droits d'administration.

Il faut [Go](https://go.dev/dl/) 1.21 ou plus récent. Go télécharge lui-même la
version exacte du projet et en vérifie l'empreinte. S'il manque, l'installeur le
dit et s'arrête.

Windows, dans PowerShell. Le dossier est ajouté au PATH de ton compte s'il y
manque.

```powershell
git clone https://github.com/terrypsv/Quaero.git
Set-Location Quaero
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer.ps1
```

macOS et Linux. Si le dossier manque au PATH, l'installeur le dit.

```bash
git clone https://github.com/terrypsv/Quaero.git
cd Quaero
./installer.sh
```

Avec `-Dev` sous Windows ou `--dev` ailleurs, la commande suit le clone et se
recompile seule.

Sans Go, un binaire par système est joint à chaque
[publication](https://github.com/terrypsv/Quaero/releases), avec son empreinte
dans `SHA256SUMS`.

À partir de la 0.5.2, GitHub signe chaque fichier publié. Avec
[gh](https://cli.github.com), vérifie avant de lancer que le binaire vient bien
de ce dépôt et de cette version, en mettant le nom du fichier et la version
téléchargés.

```text
gh attestation verify quaero-windows-amd64.exe --repo terrypsv/Quaero --signer-workflow terrypsv/Quaero/.github/workflows/release.yml --source-ref refs/tags/v0.5.2
```

La commande échoue si le fichier a changé ou vient d'ailleurs. `quaero.cdx.json`
donne l'inventaire des composants du binaire, au format CycloneDX.

**Pour auditer,** il faut aussi git 2.39.1 ou plus récent et les outils
d'analyse. Un outil absent est signalé dans le rapport, jamais ignoré en silence.
La recherche s'en passe.

```text
pipx install semgrep
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
go install golang.org/x/vuln/cmd/govulncheck@latest
go install github.com/securego/gosec/v2/cmd/gosec@latest
```

Sur un Mac Intel, semgrep s'arrête à la 1.182, ses versions suivantes n'y sont plus
fournies. `pipx install 'semgrep<1.183'` installe la dernière qui marche.

## Lancer

`quaero` ouvre l'interface dans ton navigateur, sur
`http://quaero.localhost:7777`.

Facultatif. Sans jeton, GitHub limite la recherche à 10 requêtes par minute. Un
jeton sans aucune permission en donne 30, à enregistrer une fois avec
`quaero -save-token -`, qui le range dans le coffre du système. Sous Linux, ce
coffre demande le paquet `libsecret-tools`, sinon le jeton reste dans un fichier
lisible par toi seul.

## Utilisation

L'interface a deux onglets. **rechercher** trouve des dépôts, les classe et
aide à resserrer une liste trop longue. **auditer** analyse un dépôt GitHub ou
un dossier de ta machine, filtre les constats par gravité et prépare les
signalements. Coche « Enregistrer le rapport » avant de lancer, l'analyse
reste sur ta machine et se rouvre plus tard sans réseau. Un rapport
`-scan-json` s'importe, ou se dépose sur la page, pour préparer ses
signalements depuis l'interface. Relancer Quaero reprend l'onglet déjà ouvert.

Le tri se fait sans modèle de langage. Les constats dans des tests, des
exemples ou du code généré sont rangés à part. Chaque constat se marque
confirmé, faux positif ou signalé, et la décision revient avec les analyses
suivantes du même dépôt.

La même chose existe en ligne de commande.

```text
quaero -scan owner/repo                      audite un dépôt GitHub
quaero -scan C:\chemin\du\projet             audite un dossier
quaero -scan owner/repo -scan-json r.json    garde le rapport
quaero -scan owner/repo -scan-timeout 30m    délai maximal par moteur (15 min par défaut)
quaero -scan . -scan-fail-on high            sort en 1 dès un constat grave, pour une CI
quaero -scan . -scan-sarif r.sarif           garde le rapport pour GitHub ou un éditeur
quaero -scan C:\chemin -untrusted            traite un dossier comme un dépôt tiers
quaero -advisory r.json -finding <id>        prépare un brouillon de signalement
quaero -advisory r.json -finding <id> -advisory-out brouillon.md
                                             écrit le brouillon dans un fichier
```

`-audit` note d'un coup la santé des dépôts trouvés pour une phrase, sans
ouvrir l'interface. Ce sont les mêmes dépôts, choisis dans le même ordre, que
ceux de l'interface pour cette phrase. `-audit-limit` fixe leur nombre (30 par
défaut, 1000 au plus) et `-audit-json` écrit le rapport au schéma de constat
partagé, lisible par Acta. Au-delà de quelques centaines, le quota de GitHub
peut arrêter la recherche en route, et l'audit le dit.
Un dépôt abandonné ou archivé ressort en échec (`fail`), un dépôt dormant ou
sans licence est à vérifier (`review`), les autres passent.

```text
quaero -audit "scanner de ports en go"                    note 30 dépôts
quaero -audit "scanner de ports en go" -audit-limit 10 -audit-json sante.json
```

**Autres options.** `-addr` change l'adresse d'écoute (127.0.0.1:7777 par défaut), `-no-browser` n'ouvre pas le navigateur, `-forget-token` oublie le
jeton enregistré, `-version` affiche la version. `quaero -h` donne la liste
complète.

**Codes de sortie.** `0` quand la commande va au bout, `2` en cas d'erreur ou
d'interruption. `-audit` rend `1` si au moins un dépôt est en échec. `-scan`
ne rend jamais `1`, même quand il relève des failles possibles. Tous ses
constats sortent à vérifier (`review`), parce qu'un outil d'analyse propose
des candidats et ne confirme rien. C'est le rapport qu'il faut lire, pas le
code de sortie.

## Dépôts privés

Un dépôt privé s'audite par son dossier, s'il est déjà cloné, ou par son nom
avec un jeton qui peut le lire. Quaero essaie toujours d'abord sans
identifiant, et ne sort le jeton que si GitHub le demande. Le code ne quitte
pas ta machine. Seuls le nom et la version des dépendances partent vers la
base publique OSV.

## Mettre à jour

Dans le clone, sous Windows puis ailleurs.

```powershell
git pull
powershell -NoProfile -ExecutionPolicy Bypass -File .\installer.ps1
```

```bash
git pull
./installer.sh
```

Le [journal des versions](CHANGELOG.md) dit ce qui change.

## Désinstaller

`quaero -forget-token` oublie d'abord le jeton GitHub, s'il y en a un.

```powershell
quaero -forget-token
Remove-Item "$env:USERPROFILE\.local\bin\quaero.*"
```

```bash
quaero -forget-token
rm ~/.local/bin/quaero
```

Les rapports et les décisions de tri restent dans le dossier `.quaero` de ton
profil. Efface-le pour ne rien garder.

## Compatibilité

| Système | Validé sur |
|---|---|
| Windows | Windows 11 |
| Linux | Debian 13, 64 bits |
| macOS | macOS 26, Intel |

macOS 13 est le minimum, imposé par Go. Des binaires ARM 64 bits sont publiés
pour les trois systèmes. Ils n'ont pas été essayés sur une vraie machine.

## En savoir plus

Le [guide](docs/GUIDE.md) détaille la lecture de la phrase, le classement, les
outils d'analyse et la protection de l'interface. La
[feuille de route](docs/ROADMAP.md) dit ce qui vient ensuite.

Une faille de Quaero se signale en privé, voir [SECURITY.md](SECURITY.md). Le
[modèle de menace](docs/modele-de-menace.md) dit ce que l'outil protège et ce qu'il
ne couvre pas.

## Licence

Logiciel propriétaire, tous droits réservés, voir [LICENSE](LICENSE).
