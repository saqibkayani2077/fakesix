<#
.SYNOPSIS
  Automated test for fakesix.ps1. Works on Windows PowerShell 5.1 and PowerShell 7.

.DESCRIPTION
  Builds a temporary folder of harmless files, runs fakesix.ps1 against it in a separate
  process, and checks the report. Nothing outside the temporary folders is touched, and
  they are deleted afterwards. Exits 0 when every check passes, 1 otherwise.

  Run:  powershell -NoProfile -ExecutionPolicy Bypass -File tests\test-fakesix.ps1
#>
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$checker  = Join-Path $repoRoot 'fakesix.ps1'
$hostExe  = (Get-Process -Id $PID).Path
$runId    = [guid]::NewGuid().ToString('N').Substring(0, 8)
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("fakesix-test-$runId")

$script:failures = New-Object System.Collections.Generic.List[string]
$script:checks   = 0

function Assert-That([bool]$Condition, [string]$Message) {
  $script:checks++
  if ($Condition) { Write-Host "  ok    $Message" }
  else { Write-Host "  FAIL  $Message"; $script:failures.Add($Message) }
}

# One line per file or folder: name, size, hash, streams, Zone.Identifier text, write and create times.
function Get-FixtureSnapshot([string]$Dir) {
  $lines = foreach ($item in (Get-ChildItem -LiteralPath $Dir -Recurse -Force)) {
    $rel = $item.FullName.Substring($Dir.Length).TrimStart('\')
    if ($item.PSIsContainer) {
      '{0}|dir|{1}|{2}' -f $rel, $item.LastWriteTimeUtc.Ticks, $item.CreationTimeUtc.Ticks
    } else {
      $hash    = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
      $streams = (Get-Item -LiteralPath $item.FullName -Stream * | ForEach-Object { '{0}:{1}' -f $_.Stream, $_.Length }) -join ','
      $zone    = ''
      if ($streams -match 'Zone\.Identifier') {
        $zone = (Get-Content -LiteralPath $item.FullName -Stream Zone.Identifier) -join '~'
      }
      '{0}|file|{1}|{2}|{3}|{4}|{5}|{6}' -f $rel, $item.Length, $hash, $streams, $zone, $item.LastWriteTimeUtc.Ticks, $item.CreationTimeUtc.Ticks
    }
  }
  return @($lines | Sort-Object)
}

# Runs fakesix.ps1 in its own process. Returns the exit code, console output and saved report.
function Invoke-Checker([string]$ScanDir, [string]$ReportPath) {
  $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $checker, '-NoDefaultPaths', '-ScanPath', $ScanDir, '-OutFile', $ReportPath)
  $console = (& $hostExe @argList | Out-String)
  $code = $LASTEXITCODE
  $report = ''
  if (Test-Path -LiteralPath $ReportPath) { $report = Get-Content -LiteralPath $ReportPath -Raw }
  return [pscustomobject]@{ ExitCode = $code; Console = $console; Report = $report }
}

try {
  Write-Host ("fakesix test on PowerShell {0} ({1})" -f $PSVersionTable.PSVersion, $hostExe)
  if (-not (Test-Path -LiteralPath $checker)) { throw "Cannot find fakesix.ps1 at $checker" }
  New-Item -ItemType Directory -Path $tempRoot | Out-Null

  # ---- Case 1: a folder with a recent lure, a non-lure and an old lure ----------------------
  Write-Host 'Case 1: lure files are found, other files are not'
  $fixture = Join-Path $tempRoot 'case1'
  New-Item -ItemType Directory -Path $fixture | Out-Null

  $hostUrl     = 'https://downloads.example.invalid/files/setup-4821.bin'
  $referrerUrl = 'https://games.example.invalid/free-pc-version'
  $recentLure  = 'GTA6_PC_Setup.exe'
  $oldLure     = 'GTA_VI_Crack.zip'
  $plainFile   = 'holiday-notes.txt'
  $harmless    = 'Harmless FakeSix test file. It is plain text and not a program.'

  Set-Content -LiteralPath (Join-Path $fixture $recentLure) -Value $harmless
  try {
    Set-Content -LiteralPath (Join-Path $fixture $recentLure) -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nReferrerUrl=$referrerUrl`r`nHostUrl=$hostUrl"
  } catch {
    throw "Could not write a Zone.Identifier stream (is this an NTFS drive?): $($_.Exception.Message)"
  }
  Set-Content -LiteralPath (Join-Path $fixture $plainFile) -Value $harmless
  Set-Content -LiteralPath (Join-Path $fixture $oldLure) -Value $harmless
  # Set the old date last: writing a stream or content can change the write time.
  (Get-Item -LiteralPath (Join-Path $fixture $oldLure)).LastWriteTime = (Get-Date).AddDays(-400)

  $before  = Get-FixtureSnapshot $fixture
  $report1 = Join-Path $tempRoot 'report-case1.txt'
  $run1    = Invoke-Checker $fixture $report1
  $after   = Get-FixtureSnapshot $fixture

  Assert-That ($run1.ExitCode -eq 0) "fakesix.ps1 exits with code 0 (got $($run1.ExitCode))"
  Assert-That (Test-Path -LiteralPath $report1) 'the report file was written to -OutFile'
  Assert-That ($run1.Report.Length -gt 0) 'the report file is not empty'
  Assert-That ($run1.Console -match [regex]::Escape($report1)) 'the console output says where the report was saved'
  Assert-That ($run1.Report.Contains($recentLure)) "recent lure file is listed ($recentLure)"
  Assert-That ($run1.Report.Contains($hostUrl)) 'the Zone.Identifier HostUrl is listed'
  Assert-That ($run1.Report.Contains($referrerUrl)) 'the Zone.Identifier ReferrerUrl is listed'
  Assert-That (-not $run1.Report.Contains($plainFile)) "non-lure file is not listed ($plainFile)"
  Assert-That (-not $run1.Report.Contains($oldLure)) "lure file older than 120 days is not listed ($oldLure)"
  Assert-That (-not $run1.Report.Contains('None found')) 'the report does not say "None found" when a lure file exists'
  Assert-That ($run1.Report -cmatch 'WARNING: this PC has signs of a fake GTA 6 download') 'the WARNING verdict is present'
  Assert-That ($run1.Report.Contains('Use a DIFFERENT device')) 'the "Use a DIFFERENT device" step is present'

  Assert-That ($after.Count -eq 3) "fixture still has exactly 3 files (found $($after.Count))"
  $changes = @(Compare-Object -ReferenceObject $before -DifferenceObject $after)
  Assert-That ($changes.Count -eq 0) 'fixture is unchanged: file count, hashes, streams and timestamps (read-only)'
  foreach ($c in $changes) { Write-Host ("        changed: {0} {1}" -f $c.SideIndicator, $c.InputObject) }

  # ---- Case 2: an empty folder -------------------------------------------------------------
  Write-Host 'Case 2: an empty folder gives "None found"'
  $empty = Join-Path $tempRoot 'case2'
  New-Item -ItemType Directory -Path $empty | Out-Null
  $report2 = Join-Path $tempRoot 'report-case2.txt'
  $run2    = Invoke-Checker $empty $report2

  Assert-That ($run2.ExitCode -eq 0) "fakesix.ps1 exits with code 0 (got $($run2.ExitCode))"
  Assert-That (Test-Path -LiteralPath $report2) 'the report file was written to -OutFile'
  Assert-That ($run2.Report.Contains('None found')) 'the report says "None found"'
  Assert-That (@(Get-ChildItem -LiteralPath $empty -Force).Count -eq 0) 'the empty folder is still empty (read-only)'
}
catch {
  $script:failures.Add("Test could not finish: $($_.Exception.Message)")
  Write-Host "  FAIL  Test could not finish: $($_.Exception.Message)"
}
finally {
  if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue }
}

if ($script:failures.Count -gt 0) {
  Write-Host ''
  Write-Host ("FAILED: {0} of {1} checks failed:" -f $script:failures.Count, $script:checks)
  foreach ($f in $script:failures) { Write-Host "  - $f" }
  exit 1
}
Write-Host ''
Write-Host ("PASSED: all {0} checks" -f $script:checks)
exit 0
