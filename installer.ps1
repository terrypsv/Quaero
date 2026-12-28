# Copyright (c) 2026 Terry PASSAVE. Tous droits réservés.
<#
.SYNOPSIS
    Compile Quaero et installe la commande quaero pour ton compte sous Windows.

.DESCRIPTION
    Vérifie Go, compile depuis ce dossier, place quaero.exe dans .local\bin de ton profil, ou dans le
    dossier donné par QUAERO_BIN, l'ajoute au PATH de ton compte s'il y manque, puis vérifie que la
    commande répond. Aucun droit d'administration n'est demandé.

.PARAMETER Dev
    La commande suit ce clone et se recompile seule, un git pull suffit pour la mettre à jour.

.PARAMETER Help
    Affiche l'aide courte. L'écriture --help marche aussi.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\installer.ps1
#>
[CmdletBinding(PositionalBinding = $false)]
param([switch]$Dev, [switch]$Help, [Parameter(ValueFromRemainingArguments = $true)][string[]]$Autres)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Dire([string]$Texte = '', [string]$Teinte = '', [switch]$Suite) {
    if ($Teinte -and -not $env:NO_COLOR) { Write-Host $Texte -ForegroundColor $Teinte -NoNewline:$Suite }
    else { Write-Host $Texte -NoNewline:$Suite }
}

function Refuser([string]$Raison, [string[]]$Details = @()) {
    $e = New-Object System.OperationCanceledException $Raison
    $e.Data['details'] = $Details
    throw $e
}

# Lance un programme et rend son code avec tout ce qu'il a écrit. PowerShell 5.1 prend sinon une
# ligne de la sortie d'erreur pour un échec.
function Lancer([string]$Programme, [string[]]$Arguments) {
    $reglage = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $texte = (& $Programme @Arguments 2>&1 | ForEach-Object { "$_" }) -join "`n"
        @{ Code = $LASTEXITCODE; Texte = $texte.Trim() }
    }
    finally { $ErrorActionPreference = $reglage }
}

function AfficherAide {
    Dire @'
Compile Quaero et installe la commande quaero pour ton compte.

  .\installer.ps1         copie stable, à relancer après un git pull
  .\installer.ps1 -Dev    la commande suit ce clone et se recompile seule
  .\installer.ps1 -Help   affiche cette aide

La commande va dans .local\bin de ton profil, ou dans le dossier donné par QUAERO_BIN.
Quaero demande Go 1.21 ou plus récent, qui télécharge lui-même la version exacte du
projet et en vérifie l'empreinte. Aucun droit d'administration n'est demandé.
'@
}

# Compile la copie stable à côté de l'ancienne, puis la remplace.
function PoserCopie([string]$Dossier) {
    $version = ''
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $git = Lancer 'git' @('describe', '--tags', '--always', '--dirty')
        if ($git.Code -eq 0) { $version = $git.Texte }
    }
    $exe = Join-Path $Dossier 'quaero.exe'
    $neuf = Join-Path $Dossier "quaero-$PID.neuf.exe"
    $go = Lancer 'go' @('build', '-trimpath', '-ldflags', "-s -w -X main.version=$version", '-o', $neuf, './cmd/quaero')
    if ($go.Code -ne 0) { Refuser 'La compilation a échoué.' @($go.Texte) }
    try { Move-Item -LiteralPath $neuf -Destination $exe -Force }
    catch {
        Remove-Item -LiteralPath $neuf -ErrorAction SilentlyContinue
        Refuser 'quaero.exe est en cours d''usage.' @('Arrête Quaero avec Ctrl+C dans son terminal, puis relance ce script.')
    }
    $exe
}

# Écrit un lanceur qui recompile le clone avant chaque démarrage. Go ne refait que ce qui a changé.
function PoserLanceur([string]$Dossier, [string]$Clone) {
    # %% protège un signe pour cent dans un nom de dossier. La page de code n'est changée que pour un
    # chemin accentué, que cmd lirait sinon de travers.
    $chemin = $Clone.Replace('%', '%%')
    $lignes = @('@echo off', 'rem Copyright (c) 2026 Terry PASSAVE. Tous droits reserves.')
    if ($chemin -match '[^\x20-\x7e]') { $lignes += 'chcp 65001 >nul' }
    $lignes += "go -C ""$chemin"" build -o ""$chemin\dist\quaero-dev.exe"" ./cmd/quaero || exit /b 1"
    $lignes += """$chemin\dist\quaero-dev.exe"" %*"
    $cmd = Join-Path $Dossier 'quaero.cmd'
    [IO.File]::WriteAllText($cmd, ($lignes -join "`r`n") + "`r`n", (New-Object System.Text.UTF8Encoding $false))
    $cmd
}

# Ajoute un dossier au PATH du compte. Rend vrai quand le terminal est à rouvrir.
function AjouterAuPath([string]$Dossier) {
    $connus = $env:Path -split ';' | ForEach-Object { $_.Trim('"').TrimEnd('\') }
    if ($connus -contains $Dossier) { return $false }
    # La valeur brute garde les variables comme %USERPROFILE%, que la lecture ordinaire remplace.
    $cle = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $brut = [string]$cle.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $inscrits = $brut -split ';' | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') }
        if ($inscrits -notcontains $Dossier) {
            $cle.SetValue('Path', (@($brut.TrimEnd(';'), $Dossier) | Where-Object { $_ }) -join ';', [Microsoft.Win32.RegistryValueKind]::ExpandString)
        }
    }
    finally { $cle.Close() }
    $true
}

function Installer {
    $clone = $PSScriptRoot
    $module = Join-Path $clone 'go.mod'
    if (-not (Test-Path -LiteralPath $module) -or (Get-Content -LiteralPath $module) -notcontains 'module github.com/terrypsv/Quaero') {
        Refuser 'Ce script doit rester à la racine du dépôt Quaero.' @("Dossier lu, $clone")
    }
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
        Refuser 'Go est introuvable.' @('Installe-le depuis https://go.dev/dl/, rouvre PowerShell et relance ce script.')
    }
    $dossier = if ($env:QUAERO_BIN) { $env:QUAERO_BIN } else { Join-Path $env:USERPROFILE '.local\bin' }
    $dossier = (New-Item -ItemType Directory -Force -Path $dossier).FullName.TrimEnd('\')

    Push-Location -LiteralPath $clone
    $cgo = $env:CGO_ENABLED
    try {
        $env:CGO_ENABLED = '0'
        $go = Lancer 'go' @('env', 'GOVERSION')
        if ($go.Code -ne 0) { Refuser 'Go ne peut pas préparer la version demandée par le projet.' @($go.Texte) }
        $versionGo = ($go.Texte -split "`n")[-1]
        Dire "Compilation de Quaero avec $versionGo" 'DarkGray'
        if ($Dev) {
            $commande = PoserLanceur $dossier $clone
            $ancienne = Join-Path $dossier 'quaero.exe'
            $comment = 'en mode développement, lié à ce clone'
            $suite = 'git pull suffit, la commande suit ce clone'
        }
        else {
            $commande = PoserCopie $dossier
            $ancienne = Join-Path $dossier 'quaero.cmd'
            $comment = 'en copie stable'
            $suite = 'git pull, puis relance installer.ps1'
        }
        # Les deux formes ne cohabitent pas: Windows lancerait toujours le .exe.
        if (Test-Path -LiteralPath $ancienne) {
            try { Remove-Item -LiteralPath $ancienne }
            catch { Refuser "L'ancienne commande est en cours d'usage." @('Arrête Quaero avec Ctrl+C dans son terminal, puis relance ce script.') }
        }
    }
    finally {
        $env:CGO_ENABLED = $cgo
        Pop-Location
    }

    $reponse = (Lancer $commande @('-version')).Texte
    if ($reponse -notmatch '^Quaero \S+ par Terry PASSAVE$') {
        Refuser 'La commande quaero ne répond pas comme prévu.' @("Commande, $commande", "Réponse, $reponse")
    }
    $rouvrir = AjouterAuPath $dossier

    $detail = "Installé $comment, $versionGo"
    $vide = ' ' * ([Math]::Max($reponse.Length, $detail.Length) + 2)
    Dire
    Dire "  ┌$vide┐" 'DarkCyan'
    Dire "    $reponse"
    Dire "    $detail" 'DarkGray'
    Dire "  └$vide┘" 'DarkCyan'
    Dire
    $commandes = [ordered]@{
        'quaero'                  = 'ouvre l''interface dans le navigateur'
        'quaero -scan owner/repo' = 'audite un dépôt GitHub'
        'quaero -scan .'          = 'audite le dossier courant'
        'quaero -save-token -'    = 'enregistre un jeton GitHub, facultatif'
        'quaero -h'               = 'toutes les options'
    }
    foreach ($nom in $commandes.Keys) {
        Dire ('    ' + $nom.PadRight(28)) 'DarkCyan' -Suite
        Dire " $($commandes[$nom])"
    }
    Dire
    Dire "    Mise à jour   $suite"
    Dire "    Retrait       Remove-Item '$($commande.Replace("'", "''"))'"

    # Les moteurs servent à l'audit seulement: leur absence se dit, sans rien bloquer.
    $manque = foreach ($outil in 'git', 'semgrep', 'osv-scanner', 'govulncheck', 'gosec') {
        $range = foreach ($d in 'go\bin', '.local\bin') { Join-Path $env:USERPROFILE "$d\$outil.exe" }
        if (-not (Get-Command $outil -ErrorAction SilentlyContinue) -and -not (Test-Path -LiteralPath $range[0]) -and -not (Test-Path -LiteralPath $range[1])) { $outil }
    }
    if ($manque) {
        Dire
        Dire "  Pour auditer, il manque $($manque -join ' ')." 'DarkYellow'
        Dire '  La section Installer du README donne les commandes. La recherche marche déjà.'
    }
    if ($rouvrir) {
        Dire
        Dire '  Ferme et rouvre le terminal pour que la commande quaero soit reconnue.' 'DarkYellow'
    }
    Dire
}

$encodage = $null
try {
    $encodage = [Console]::OutputEncoding
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
}
catch { $encodage = $null }
$code = 0
try {
    foreach ($option in @($Autres | Where-Object { $_ })) {
        switch ($option) {
            '--dev' { $Dev = $true }
            { $_ -in '--help', '--aide', '-h' } { $Help = $true }
            default { Refuser "Option inconnue, $option." @('Options possibles, -Dev et -Help.') }
        }
    }
    if ($Help) { AfficherAide } else { Installer }
}
catch {
    $code = 1
    Dire
    Dire "Installation arrêtée. $($_.Exception.Message)" 'Red'
    foreach ($detail in @($_.Exception.Data['details'])) { if ($detail) { Dire "  $detail" } }
}
finally {
    if ($encodage) { [Console]::OutputEncoding = $encodage }
}
exit $code
