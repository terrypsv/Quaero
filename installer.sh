#!/usr/bin/env bash
# Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.
#
# Compile Quaero depuis ce dossier et installe la commande quaero pour ton
# compte, sous macOS et Linux. Aucun droit d'administration n'est demandé.

set -euo pipefail

clone=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
cible=${QUAERO_BIN:-$HOME/.local/bin}
suivi=non

BLEU='' GRAS='' PALE='' ALERTE='' NORMAL=''
if [[ -t 1 && -z ${NO_COLOR:-} && ${TERM:-dumb} != dumb ]]; then
    BLEU=$'\033[36m' GRAS=$'\033[1m' PALE=$'\033[2m' ALERTE=$'\033[33m' NORMAL=$'\033[0m'
fi

aide() {
    cat <<'TEXTE'
Compile Quaero et installe la commande quaero pour ton compte.

  ./installer.sh          copie stable, à relancer après un git pull
  ./installer.sh --dev    la commande suit ce clone et se recompile seule
  ./installer.sh --help   affiche cette aide

La commande va dans ~/.local/bin, ou dans le dossier donné par QUAERO_BIN.
Quaero demande Go 1.21 ou plus récent, qui télécharge lui-même la version
exacte du projet et en vérifie l'empreinte. Le script ne demande jamais sudo.
TEXTE
}

# echec <raison> [détail...]
echec() {
    printf '\nInstallation arrêtée. %s\n' "$1" >&2
    shift
    if (($#)); then printf '  %s\n' "$@" >&2; fi
    exit 1
}

# Entoure un chemin de guillemets simples, pour qu'il se recopie tel quel.
entre_guillemets() {
    local reste=$1 sortie=''
    while [[ $reste == *\'* ]]; do
        sortie+="${reste%%\'*}'\\''"
        reste=${reste#*\'}
    done
    printf "'%s'" "$sortie$reste"
}

for option in "$@"; do
    case $option in
        --dev) suivi=oui ;;
        --help | --aide | -h) aide; exit 0 ;;
        *) echec "Option inconnue, $option." "Options possibles, --dev et --help." ;;
    esac
done

((EUID != 0)) || echec "Lance ce script sans sudo." \
    "Quaero s'installe pour ton compte, sans droit d'administration."
grep -qx 'module github.com/terrypsv/Quaero' "$clone/go.mod" 2>/dev/null ||
    echec "Ce script doit rester à la racine du dépôt Quaero." "Dossier lu, $clone"
command -v go >/dev/null 2>&1 || echec "Go est introuvable." \
    "Installe-le depuis https://go.dev/dl/, rouvre le terminal et relance ce script."

cd -- "$clone"
go_utilise=$(go env GOVERSION 2>&1) ||
    echec "Go ne peut pas préparer la version demandée par le projet." "$go_utilise"
printf '%s\n' "${PALE}Compilation de Quaero avec $go_utilise${NORMAL}"

mkdir -p -- "$cible"
cible=$(cd -- "$cible" && pwd -P)
commande=$cible/quaero
neuf=$(mktemp "$cible/.quaero.XXXXXX")
trap 'rm -f -- "$neuf"' EXIT

if [[ $suivi == oui ]]; then
    {
        printf '#!/usr/bin/env bash\n# Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.\n'
        printf 'set -e\nclone=%s\n' "$(entre_guillemets "$clone")"
        # shellcheck disable=SC2016 # ces variables appartiennent au lanceur
        printf '%s\n' 'go -C "$clone" build -o "$clone/dist/quaero-dev" ./cmd/quaero' \
            'exec "$clone/dist/quaero-dev" "$@"'
    } >"$neuf"
    comment="en mode développement, lié à ce clone"
    suite="git pull suffit, la commande suit ce clone"
else
    version=$(git describe --tags --always --dirty 2>/dev/null || true)
    journal=$(CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$neuf" ./cmd/quaero 2>&1) ||
        echec "La compilation a échoué." "$journal"
    comment="en copie stable"
    suite="git pull, puis ./installer.sh"
fi
chmod 755 "$neuf"
# Un renommage remplace la commande d'un coup, même si Quaero tourne.
mv -f -- "$neuf" "$commande"
trap - EXIT

reponse=$("$commande" -version 2>&1) || true
[[ $reponse == "Quaero "*" par Terry PASSAVE" ]] ||
    echec "La commande quaero ne répond pas comme prévu." "Commande, $commande" "Réponse, ${reponse:-aucune}"

detail="Installé $comment, $go_utilise"
cadre=$((${#reponse} > ${#detail} ? ${#reponse} : ${#detail}))
cadre=$((cadre + 2))
printf '\n  %s┌%*s┐%s\n' "$BLEU" "$cadre" '' "$NORMAL"
printf '    %s\n' "$GRAS$reponse$NORMAL" "$PALE$detail$NORMAL"
printf '  %s└%*s┘%s\n\n' "$BLEU" "$cadre" '' "$NORMAL"
while IFS='|' read -r quoi effet; do
    printf '    %s%-28s%s %s\n' "$BLEU" "$quoi" "$NORMAL" "$effet"
done <<'LISTE'
quaero|ouvre l'interface dans le navigateur
quaero -scan owner/repo|audite un dépôt GitHub
quaero -scan .|audite le dossier courant
quaero -save-token -|enregistre un jeton GitHub, facultatif
quaero -h|toutes les options
LISTE
printf '\n    Mise à jour   %s\n    Retrait       rm %s\n' "$suite" "$(entre_guillemets "$commande")"

# Les moteurs servent à l'audit seulement: leur absence se dit, sans rien bloquer.
manque=()
for outil in git semgrep osv-scanner govulncheck gosec; do
    [[ -x $HOME/go/bin/$outil || -x $HOME/.local/bin/$outil ]] || command -v "$outil" >/dev/null 2>&1 || manque+=("$outil")
done
if ((${#manque[@]})); then
    printf '\n  %s\n  %s\n' "${ALERTE}Pour auditer, il manque ${manque[*]}.${NORMAL}" \
        "La section Installer du README donne les commandes. La recherche marche déjà."
fi
case ":$PATH:" in
    *":$cible:"*) ;;
    *) printf '\n  %s\n' "${ALERTE}Ajoute $cible au PATH, puis rouvre le terminal, pour que la commande quaero soit reconnue.${NORMAL}" ;;
esac
printf '\n'
