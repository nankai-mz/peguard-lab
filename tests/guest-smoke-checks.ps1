param([Parameter(Mandatory=$true)][string]$ProjectRoot)
# Simulates VMware and event/process APIs in this short-lived test process.
# Never installs a service, launches a child process, or reads real Sysmon logs.
$ErrorActionPreference = 'Stop'
$global:PEGuardSmokeMock = [pscustomobject]@{ processes=@(); queryKinds=@() }
function Get-CimInstance { param([string]$ClassName) return [pscustomobject]@{Manufacturer='VMware, Inc.'; Model='VMware Virtual Platform'} }
function Get-NetAdapter { return @() }
function Start-Sleep { param([int]$Seconds, [int]$Milliseconds) }
function Start-Process {
    param([string]$FilePath, [string[]]$ArgumentList, [switch]$PassThru, [string]$WindowStyle)
    $state = $global:PEGuardSmokeMock
    $process = [pscustomobject]@{
        Id=(1000 + $state.processes.Count); Handle=[IntPtr]::Zero; ExitCode=0; HasExited=$false
        Image=$FilePath; CommandLine=($FilePath + ' ' + ($ArgumentList -join ' '))
        StartUtc=[DateTime]::UtcNow; ProcessGuid=[Guid]::NewGuid().ToString('B')
    }
    $process | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($milliseconds) return $true }
    $process | Add-Member -MemberType ScriptMethod -Name Refresh -Value { }
    $process | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }
    $process | Add-Member -MemberType ScriptMethod -Name Kill -Value { $this.HasExited=$true }
    $state.processes += $process
    return $process
}
function Get-WinEvent {
    param([string]$ListLog, [hashtable]$FilterHashtable, [int]$MaxEvents, [string]$ErrorAction)
    if ($ListLog) { return [pscustomobject]@{LogName=$ListLog} }
    $state = $global:PEGuardSmokeMock
    $state.queryKinds += $FilterHashtable.StartTime.Kind.ToString()
    foreach ($process in $state.processes) {
        $time = $process.StartUtc.ToString('o')
        $image = [Security.SecurityElement]::Escape($process.Image)
        $command = [Security.SecurityElement]::Escape($process.CommandLine)
        $raw = '<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID>' +
            '<EventRecordID>' + $process.Id + '</EventRecordID><TimeCreated SystemTime="' + $time + '"/>' +
            '<Computer>' + $env:COMPUTERNAME + '</Computer></System><EventData>' +
            '<Data Name="ProcessId">' + $process.Id + '</Data><Data Name="ProcessGuid">' + $process.ProcessGuid + '</Data>' +
            '<Data Name="Image">' + $image + '</Data><Data Name="CommandLine">' + $command + '</Data></EventData></Event>'
        $record = [pscustomobject]@{ RawXml=$raw }
        $record | Add-Member -MemberType ScriptMethod -Name ToXml -Value { return $this.RawXml }
        $record | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }
        Write-Output $record
    }
}
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('PEGuardSmokeTest_' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $temporary
try {
    $output = @(& (Join-Path $ProjectRoot 'guest-kit-v3\guest-sysmon-smoke-v3.ps1') -OutputRoot $temporary)
    if ($global:PEGuardSmokeMock.processes.Count -ne 3) { throw 'Expected three simulated processes.' }
    if (@($global:PEGuardSmokeMock.queryKinds | Where-Object { $_ -ne 'Local' }).Count -gt 0) { throw 'Collector queried using a non-local DateTime.' }
    $run = @(Get-ChildItem -LiteralPath $temporary -Directory)
    if ($run.Count -ne 1) { throw 'Expected one isolated test directory.' }
    $manifestPath = Join-Path $run[0].FullName 'run-manifest.json'
    $rawManifest = Get-Content -LiteralPath $manifestPath -Raw
    $manifest = $rawManifest | ConvertFrom-Json
    if (-not $manifest.observed_expected_processes -or $manifest.collector_version -ne 'peguard-smoke-v3') { throw 'Process capture status is invalid.' }
    # PowerShell 7 may deserialize ISO strings into DateTime objects automatically.
    if ($rawManifest -notmatch '"start_utc"\s*:\s*"[^"]*Z"' -or
        $rawManifest -notmatch '"end_utc"\s*:\s*"[^"]*Z"') { throw 'Manifest lost UTC timestamps.' }
    $status = Get-Content -LiteralPath (Join-Path $run[0].FullName 'capture-status.json') -Raw | ConvertFrom-Json
    if ($status.status -ne 'exported; host verification pending') { throw 'Capture status was not updated.' }
    $zip = Join-Path $run[0].FullName 'peguard-selftest.zip'
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        if (($archive.Entries.FullName | Sort-Object) -join ',' -ne 'events.xml,run-manifest.json') { throw 'Unexpected ZIP contents.' }
    } finally { $archive.Dispose() }
    # The generated inputs are explicitly relabeled before invoking the checker.
    # None of these synthetic files are kept as guest execution evidence.
    $manifest.source_kind = 'synthetic_fixture'
    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
    $reportPath = Join-Path $run[0].FullName 'verification.json'
    & (Join-Path $ProjectRoot '.venv\Scripts\python.exe') -m peguard verify-sysmon --events (Join-Path $run[0].FullName 'events.xml') --run-manifest $manifestPath --rule (Join-Path $ProjectRoot 'rules\sigma\proc_creation_ransomware_shadowcopy_delete.yml') --rule (Join-Path $ProjectRoot 'rules\sigma\proc_creation_suspicious_powershell.yml') --allow-synthetic --output $reportPath
    if ($LASTEXITCODE -ne 0) { throw 'Synthetic collector/checker integration failed.' }
    $verification = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
    if (-not $verification.passed -or $verification.source_kind -ne 'synthetic_fixture') { throw 'Synthetic report is invalid.' }
    Write-Output ([ordered]@{
        scope='mock collector + synthetic checker only; no actual guest/process/Sysmon execution'
        ps_version=$PSVersionTable.PSVersion.ToString(); passed=$true
        checks=@('three process markers','local queries','UTC manifest','capture status','two-file ZIP','synthetic Sigma/checker integration')
    } | ConvertTo-Json -Depth 4)
} finally {
    $absolute = [IO.Path]::GetFullPath($temporary)
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if (-not $absolute.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'Cleanup path escaped temp directory.' }
    Remove-Item -LiteralPath $absolute -Recurse -Force
}
