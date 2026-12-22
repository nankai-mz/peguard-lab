# Reproducible signed-reference suite. All benchmark child processes run serially.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(1,128)][int]$MaxReferences = 128,
    [ValidateRange(1,10000)][int]$MaxCandidates = 192,
    [int[]]$Workers = @(1,2,4,8),
    [ValidateRange(1,100)][int]$Repeats = 3,
    [ValidateRange(1,100)][int]$ComparisonRepeats = 5
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Run in PowerShell 7.' }
if (-not $Workers -or ($Workers | Where-Object { $_ -lt 1 }) -or (@($Workers | Select-Object -Unique).Count -ne $Workers.Count)) {
    throw 'Worker counts must be distinct positive integers.'
}
$projectRoot = Split-Path -Parent $PSScriptRoot
$python = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Project Python environment is missing.' }
$destination = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $destination) { throw 'Choose a new output directory; prior results are preserved.' }
$null = New-Item -ItemType Directory -Path $destination
& (Join-Path $PSScriptRoot 'collect-signed-reference.ps1') -OutputDirectory (Join-Path $destination 'references') `
    -MaxReferences $MaxReferences -MaxCandidates $MaxCandidates
$manifest = Join-Path $destination 'references\reference-manifest.csv'
$hashArgs = @('--hash-db', (Join-Path $projectRoot 'rules\hashes\malware_hashes.json'))
$yaraArgs = @($hashArgs)
foreach ($name in @('hacktools.yar','packers.yar','ransomware.yar')) {
    $yaraArgs += @('--yara-rule', (Join-Path $projectRoot "rules\yara\$name"))
}
$fuzzyArgs = @($yaraArgs) + @('--fuzzy-db', (Join-Path $projectRoot 'rules\fuzzy\fuzzy_signatures.json'))
foreach ($profile in @('sha256-final','yara','yara-fuzzy','scheduler-ab')) {
    $engineArgs = switch ($profile) {
        'sha256-final' { $hashArgs }
        'yara' { $yaraArgs }
        default { $fuzzyArgs }
    }
    $runWorkers = $Workers
    $runRepeats = $Repeats
    $orderArgs = @()
    if ($profile -eq 'scheduler-ab') {
        $runWorkers = @($Workers | Where-Object { $_ -in @(4,8) })
        if (-not $runWorkers) { $runWorkers = $Workers }
        $runRepeats = $ComparisonRepeats
        $orderArgs = @('--compare-order')
    }
    & $python '-X' 'utf8' '-m' 'peguard' 'benchmark' '--manifest' $manifest `
        '--output-dir' (Join-Path $destination $profile) '--workers' @runWorkers `
        '--repeats' $runRepeats @engineArgs @orderArgs
    if ($LASTEXITCODE -ne 0) { throw "Benchmark $profile failed or had incomplete/inconsistent results; inspect its logs." }
}
Write-Output "Completed read-only reference suite: $destination"
