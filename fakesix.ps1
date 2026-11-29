<#
.SYNOPSIS
  FakeSix - check whether a fake "GTA 6 for PC" download ran on this PC, and what to do now.

.DESCRIPTION
  Read-only. It changes nothing, installs nothing and deletes nothing.
  It only sends data anywhere if you set ABUSECH_AUTH_KEY: then it sends the SHA256 fingerprints
  (never the files) of suspicious downloads to abuse.ch MalwareBazaar to see if they are known malware.

  There is no real GTA 6 for PC. Rockstar has not released one. Any file claiming to be it is fake.

.PARAMETER ScanPath
  Extra folders to check. Downloads, Desktop and Temp are always checked.

.PARAMETER Days
  How far back to look at downloaded files (default 120 days).

.PARAMETER OutFile
  Where to save the report (default: FakeSix-report.txt on your Desktop).
#>
[CmdletBinding()]
param(
  [string[]]$ScanPath = @(),
  [int]$Days = 120,
  [string]$OutFile = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'FakeSix-report.txt'),
  [switch]$NoDefaultPaths
)

$ErrorActionPreference = 'SilentlyContinue'
$report = New-Object System.Collections.Generic.List[string]
function Say([string]$text = '') { $report.Add($text); Write-Host $text }
function Head([string]$text) { Say ''; Say ('== ' + $text + ' ' + ('=' * [Math]::Max(0, 60 - $text.Length))) }

# Names fake GTA 6 downloads use. Matched against file names only.
$lurePattern = '(?i)(gta[\s._-]*(6|vi)\b|gta[\s._-]*(6|vi)[\s._-]|grand[\s._-]*theft[\s._-]*auto[\s._-]*(6|vi)\b|leonida|vice[\s._-]*city[\s._-]*(2026|pc)|gta6|gtavi)'
$riskyExt = '\.(exe|msi|scr|bat|cmd|ps1|vbs|js|lnk|zip|rar|7z|iso|img)$'

$findings = [ordered]@{ LureFiles = @(); DefenderHits = @(); KnownBad = @(); Startup = @() }

Say 'FakeSix - fake GTA 6 download check'
Say ("Run on {0} by {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'), $env:USERNAME)
Say 'This tool is read-only. It is not an antivirus and cannot prove a PC is clean.'

# 1. Windows Security history ------------------------------------------------
Head 'What Windows Security already caught'
$detections = @(Get-MpThreatDetection)
if ($null -eq $detections -or $detections.Count -eq 0 -or $null -eq $detections[0]) {
  $mp = Get-MpComputerStatus
  if ($null -eq $mp) {
    Say 'Could not read Windows Security history (another antivirus may be in charge, or run this as administrator).'
  } else {
    Say 'Windows Security has no detections on record.'
  }
} else {
  $threats = @{}
  foreach ($t in @(Get-MpThreat)) { if ($t) { $threats[[string]$t.ThreatID] = $t.ThreatName } }
  foreach ($d in $detections | Sort-Object InitialDetectionTime -Descending) {
    $name = $threats[[string]$d.ThreatID]; if (-not $name) { $name = "Threat ID $($d.ThreatID)" }
    $res = ($d.Resources -join '; ')
    $line = "{0:yyyy-MM-dd HH:mm}  {1}  {2}" -f $d.InitialDetectionTime, $name, $res
    Say $line
    if ($name -match '(?i)(stealer|vidar|lumma|redline|stealc|raccoon|warden|rat|njrat|dcrat|grabber|ransom|chaos|trojan)' -or $res -match $lurePattern) {
      $findings.DefenderHits += $line
    }
  }
}

# 2. Downloaded files with GTA 6 lure names ----------------------------------
Head 'Files that look like fake GTA 6 downloads'
$paths = @()
if (-not $NoDefaultPaths) {
  $paths += (Join-Path $env:USERPROFILE 'Downloads'), ([Environment]::GetFolderPath('Desktop')), $env:TEMP
}
$paths += $ScanPath
$since = (Get-Date).AddDays(-$Days)
foreach ($p in $paths | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique) {
  Get-ChildItem -LiteralPath $p -Recurse -File -Depth 3 -Force |
    Where-Object { $_.LastWriteTime -ge $since -and $_.Name -match $lurePattern } |
    ForEach-Object {
      $f = $_
      $src = ''
      $zone = Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier
      if ($zone) {
        $hostUrl = ($zone | Where-Object { $_ -like 'HostUrl=*' }) -replace '^HostUrl=', ''
        $ref = ($zone | Where-Object { $_ -like 'ReferrerUrl=*' }) -replace '^ReferrerUrl=', ''
        if ($hostUrl) { $src = "downloaded from $hostUrl" }
        if ($ref) { $src += " (page: $ref)" }
      }
      $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
      $item = [pscustomobject]@{ Path = $f.FullName; Size = $f.Length; When = $f.LastWriteTime; Source = $src; Sha256 = $hash; Risky = ($f.Name -match $riskyExt) }
      $findings.LureFiles += $item
      Say ("{0:yyyy-MM-dd}  {1}  ({2:N1} MB){3}" -f $item.When, $item.Path, ($item.Size / 1MB), $(if ($src) { "`n            $src" } else { '' }))
    }
}
if ($findings.LureFiles.Count -eq 0) { Say 'None found in the folders checked.' }

# 3. Optional: known-malware lookup by fingerprint ---------------------------
Head 'Known-malware lookup'
$key = $env:ABUSECH_AUTH_KEY
if (-not $key) {
  Say 'Skipped: set ABUSECH_AUTH_KEY (free key from auth.abuse.ch) to check fingerprints against MalwareBazaar.'
} elseif ($findings.LureFiles.Count -eq 0) {
  Say 'Nothing to look up.'
} else {
  foreach ($item in $findings.LureFiles) {
    try {
      $r = Invoke-RestMethod -Method Post -Uri 'https://mb-api.abuse.ch/api/v1/' -Headers @{ 'Auth-Key' = $key } -Body @{ query = 'get_info'; hash = $item.Sha256 } -TimeoutSec 20
      if ($r.query_status -eq 'ok' -and $r.data) {
        $sig = $r.data[0].signature; if (-not $sig) { $sig = 'malware' }
        $line = "KNOWN MALWARE ($sig): $($item.Path)"
        $findings.KnownBad += $line; Say $line
      } else { Say "Not in MalwareBazaar (does not mean safe): $($item.Path)" }
    } catch { Say "Lookup failed for $($item.Path): $($_.Exception.Message)" }
  }
}

# 4. Things that start with Windows from odd places --------------------------
Head 'Programs set to start with Windows from user folders'
$runKeys = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
foreach ($k in $runKeys) {
  $props = Get-ItemProperty -Path $k
  if ($props) {
    $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
      $v = [string]$_.Value
      if ($v -match '(?i)\\(AppData\\(Local\\Temp|Roaming)|Temp|Downloads|Public)\\' -and $v -notmatch '(?i)\\(Microsoft|Discord|Spotify|Steam|Zoom|Teams|OneDrive|Google|Dropbox|Slack)\\') {
        $line = "$($_.Name): $v"; $findings.Startup += $line; Say $line
      }
    }
  }
}
$startupDir = [Environment]::GetFolderPath('Startup')
Get-ChildItem -LiteralPath $startupDir -File | Where-Object { $_.Name -notmatch '(?i)desktop\.ini' } | ForEach-Object {
  $line = "Startup folder: $($_.FullName)"; $findings.Startup += $line; Say $line
}
Get-ScheduledTask | Where-Object { $_.TaskPath -eq '\' -and $_.State -ne 'Disabled' } | ForEach-Object {
  foreach ($a in $_.Actions) {
    $exe = [string]$a.Execute
    if ($exe -match '(?i)\\(AppData|Temp|Downloads|Public)\\' -and $exe -notmatch '(?i)\\(Microsoft\\OneDrive|Zoom|Discord|Spotify|Google|Dropbox|Slack)\\') { $line = "Scheduled task '$($_.TaskName)': $exe $($a.Arguments)"; $findings.Startup += $line; Say $line }
  }
}
if ($findings.Startup.Count -eq 0) { Say 'Nothing unusual found.' }
else { Say 'These are not proof of malware. Check any you do not recognise.' }

# 5. What was on this PC to steal --------------------------------------------
Head 'What a password stealer could have taken from this PC'
$la = $env:LOCALAPPDATA; $ra = $env:APPDATA
$assets = [ordered]@{
  'Google Chrome (saved passwords, cookies, cards)' = "$la\Google\Chrome\User Data"
  'Microsoft Edge (saved passwords, cookies, cards)' = "$la\Microsoft\Edge\User Data"
  'Brave (saved passwords, cookies)'                = "$la\BraveSoftware\Brave-Browser\User Data"
  'Opera / Opera GX (saved passwords, cookies)'      = "$ra\Opera Software"
  'Firefox (saved passwords, cookies)'               = "$ra\Mozilla\Firefox\Profiles"
  'Discord (login token)'                            = "$ra\discord"
  'Steam (login session)'                            = "${env:ProgramFiles(x86)}\Steam\config"
  'Epic Games Launcher (login session)'              = "$la\EpicGamesLauncher"
  'Rockstar Games Launcher (login session)'          = "$env:USERPROFILE\Documents\Rockstar Games\Launcher"
  'Telegram Desktop (session)'                       = "$ra\Telegram Desktop"
  'Exodus wallet'                                    = "$ra\Exodus"
  'Atomic wallet'                                    = "$ra\atomic"
  'Electrum wallet'                                  = "$ra\Electrum"
}
$present = @()
foreach ($name in $assets.Keys) { if (Test-Path $assets[$name]) { $present += $name; Say "  - $name" } }
# MetaMask and other browser wallets live in extension folders
$walletExt = @{ 'nkbihfbeogaeaoehlefnkodbefgpgknn' = 'MetaMask'; 'bfnaelmomeimhlpmgjnjophhpkkoljpa' = 'Phantom'; 'hnfanknocfeofbddgcijnmhnfnkdnaad' = 'Coinbase Wallet' }
foreach ($root in "$la\Google\Chrome\User Data", "$la\Microsoft\Edge\User Data", "$la\BraveSoftware\Brave-Browser\User Data") {
  foreach ($id in $walletExt.Keys) {
    if (Get-ChildItem -Path "$root\*\Extensions\$id" -Directory) { $w = "$($walletExt[$id]) browser wallet"; if ($present -notcontains $w) { $present += $w; Say "  - $w" } }
  }
}
if ($present.Count -eq 0) { Say '  None of the usual targets were found.' }

# 6. Verdict and recovery plan -----------------------------------------------
Head 'Result'
$ran = ($findings.DefenderHits.Count -gt 0) -or ($findings.KnownBad.Count -gt 0) -or (@($findings.LureFiles | Where-Object Risky).Count -gt 0)
if ($ran) {
  Say 'WARNING: this PC has signs of a fake GTA 6 download or a password stealer.'
  Say 'Even if Windows Security removed it, assume anything it could reach was stolen before it was caught.'
} else {
  Say 'No known sign of a fake GTA 6 download was found in the places checked.'
  Say 'That is not proof the PC is clean. If you ran a "GTA 6 PC" file, follow the plan below anyway.'
}

Head 'What to do now, in this order'
Say '1. Use a DIFFERENT device (your phone) for the steps below. A stealer may still be watching this PC.'
Say '2. Email first: change your email password and sign out all other sessions.'
Say '   Google: https://myaccount.google.com/security  |  Microsoft: https://account.microsoft.com/security'
$step = 3
if ($present -match 'Discord') { Say "$step. Discord: change your password (this logs out stolen tokens) and turn on 2FA. https://discord.com/app -> User Settings -> My Account"; $step++ }
if ($present -match 'Steam') { Say "$step. Steam: change password, then 'Deauthorize all other devices'. https://store.steampowered.com/account/"; $step++ }
if ($present -match 'Epic') { Say "$step. Epic Games: change password, sign out everywhere, turn on 2FA. https://www.epicgames.com/account/password"; $step++ }
if ($present -match 'Rockstar') { Say "$step. Rockstar: change password and turn on 2-step. https://socialclub.rockstargames.com/settings"; $step++ }
if ($present -match 'wallet') { Say "$step. Crypto: move funds to a NEW wallet created on a clean device. Changing a password does not protect a stolen wallet seed."; $step++ }
if ($present -match 'browser|Firefox|Chrome|Edge|Brave|Opera') { Say "$step. Every password saved in your browser: change them, banks and shopping first. Remove saved cards and tell your bank."; $step++ }
Say "$step. Turn on two-step login everywhere it is offered."; $step++
Say "$step. Clean the PC: run a Microsoft Defender Offline scan (Windows Security -> Virus & threat protection -> Scan options),"
Say '   or back up your files and reset Windows (Settings -> System -> Recovery). A reset is the only sure cure.'
Say ''
Say 'Remember: there is no GTA 6 for PC yet. Anything offering it - "crack", "repack", "early access", "60fps patch" - is fake.'

$report | Set-Content -LiteralPath $OutFile -Encoding UTF8
Write-Host ''
Write-Host "Report saved to $OutFile"
