# File-copy checks with synthetic ZIPs and mocked VMware/network inventory.
param([Parameter(Mandatory=$true)][string]$OutputPath)
$ErrorActionPreference = 'Stop'
$projectPath = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $projectPath 'scripts\guest-return-selftest.ps1'
$source = [IO.File]::ReadAllText($scriptPath)
$source = $source.Replace('$sourcePath = "C:\PEGuardSelfTest\RUN_$runId\peguard-selftest.zip"', '$sourcePath = $fixtureZip')
$source = $source.Replace('$destinationPath = ''\\vmware-host\Shared Folders\PEGuardReturn\peguard-selftest.zip''', '$destinationPath = $fixtureDestination')
if ($source.Contains('C:\PEGuardSelfTest') -or $source.Contains('\\vmware-host')) {
    throw 'Production paths must be replaced before file-copy tests.'
}
$body = [scriptblock]::Create($source)
$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('PEGuardReturnCheck_' + [guid]::NewGuid().ToString('N'))
$fixtureZip = Join-Path $fixtureRoot 'source.zip'
$fixtureDestination = Join-Path $fixtureRoot 'returned.zip'
$null = New-Item -ItemType Directory -Path $fixtureRoot
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$script:mockManufacturer = 'VMware, Inc.'
$script:mockNetworkUp = $false
function Get-CimInstance { [pscustomobject]@{Manufacturer=$script:mockManufacturer; Model='Synthetic fixture'} }
function Get-NetAdapter { if ($script:mockNetworkUp) { [pscustomobject]@{Status='Up'} } }
function Write-Fixture([string]$RunId, [string[]]$Names=@('events.xml', 'run-manifest.json')) {
    if (Test-Path -LiteralPath $fixtureZip) { Remove-Item -LiteralPath $fixtureZip }
    $archive = [IO.Compression.ZipFile]::Open($fixtureZip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($name in $Names) {
            $entry = $archive.CreateEntry($name)
            $writer = [IO.StreamWriter]::new($entry.Open())
            try {
                if ($name -eq 'run-manifest.json') {
                    $writer.Write(([ordered]@{schema_version=2;source_kind='guest_sysmon_export';run_id=$RunId;
                        collector_version='peguard-smoke-v3';test_only='synthetic file-copy fixture, not Sysmon evidence'} | ConvertTo-Json))
                } else { $writer.Write('<Events/>') }
            } finally { $writer.Dispose() }
        }
    } finally { $archive.Dispose() }
}
function Expect-Refusal([string]$Label) {
    $refused = $false
    try { $null = & $body } catch { $refused = $true }
    if (-not $refused) { throw "Expected refusal: $Label" }
}
$checks = [Collections.Generic.List[string]]::new()
try {
    $runId = 'c24b4df7bbc44f9e9de4cdf20b3732a6'
    Write-Fixture $runId
    $output = @(& $body)
    if ($output -notcontains 'RETURN_OK' -or -not (Test-Path -LiteralPath $fixtureDestination)) { throw 'Copy failed' }
    if ((Get-FileHash -LiteralPath $fixtureZip).Hash -ne (Get-FileHash -LiteralPath $fixtureDestination).Hash) { throw 'Hash mismatch' }
    $checks.Add('valid synthetic ZIP copied and checksums match')
    $null = & $body
    $checks.Add('same ZIP rerun is idempotent')
    [IO.File]::WriteAllText($fixtureDestination, 'existing different file')
    Expect-Refusal 'existing different destination'
    if ([IO.File]::ReadAllText($fixtureDestination) -ne 'existing different file') { throw 'Destination overwritten' }
    $checks.Add('different existing destination preserved')
    Remove-Item -LiteralPath $fixtureDestination
    Write-Fixture ('0' * 32)
    Expect-Refusal 'wrong run ID'
    $checks.Add('wrong run refused')
    foreach ($names in @(
        @('events.xml', 'run-manifest.json', 'extra.exe'),
        @('../events.xml', 'run-manifest.json'),
        @('events.xml', 'run-manifest.json', 'run-manifest.json'))) {
        Write-Fixture $runId $names
        Expect-Refusal 'extra, traversal or duplicate entry'
    }
    $checks.Add('extra, traversal and duplicate entries refused')
    Write-Fixture $runId
    $script:mockManufacturer = 'Physical host'
    Expect-Refusal 'not VMware guest'
    $script:mockManufacturer = 'VMware, Inc.'
    $script:mockNetworkUp = $true
    Expect-Refusal 'network Up'
    $checks.Add('host and connected-network guards refused')
    if (Test-Path -LiteralPath $fixtureDestination) { throw 'A negative case wrote the destination' }
    [ordered]@{source_kind='synthetic_fixture';scope='mock inventory and local ZIP copy only; no guest Sysmon acceptance';
        powershell_version=$PSVersionTable.PSVersion.ToString();passed=$true;checks=@($checks);
        script_sha256=(Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash.ToLowerInvariant()} |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
    Write-Output "PASS: $($checks.Count) file-copy/guard categories, synthetic fixtures only."
} finally {
    $resolved = [IO.Path]::GetFullPath($fixtureRoot)
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    if ((Split-Path -Parent $resolved).TrimEnd('\') -ne $tempRoot.TrimEnd('\') -or
        (Split-Path -Leaf $resolved) -notlike 'PEGuardReturnCheck_*') { throw 'Unsafe temporary cleanup target' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
