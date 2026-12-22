# Run on the host using PowerShell 7. Only creates new media; never edits a VMX.
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Build the kit using PowerShell 7.' }
$project = Split-Path $PSScriptRoot -Parent
$kit = Join-Path $project 'guest-kit-v3'
$iso = Join-Path $project 'guest-kit-v3.iso'
$cloneDirectory = Join-Path (Split-Path $project -Parent) 'VMs\PEGuard-Isolated'
$cloneIso = Join-Path $cloneDirectory 'guest-kit-v3.iso'
foreach ($destination in @($kit,$iso,$cloneIso)) {
    if (Test-Path -LiteralPath $destination) { throw "Immutable output already exists: $destination" }
}
if (-not (Test-Path -LiteralPath (Join-Path $cloneDirectory 'Win10-Malware-Lab.vmx'))) {
    throw 'Expected workspace clone is missing.'
}
$tool = Join-Path $project 'guest-kit-v2\Sysmon64.exe'
$signature = Get-AuthenticodeSignature -LiteralPath $tool
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notlike '*O=Microsoft Corporation*') {
    throw 'Existing Sysmon tool must have a valid Microsoft signature.'
}
if ((Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash.ToLowerInvariant() -ne
    '83d31f2478dc6716cfdbf69e5c384bf043072b5f0d8d7b2eea365f709fda4352') {
    throw 'Sysmon bytes differ from the previously validated v2 tool.'
}
$null = New-Item -ItemType Directory -Path $kit
foreach ($name in @('guest-install-and-smoke-v3.ps1','guest-sysmon-smoke-v3.ps1','export-sysmon-v3.ps1','sysmon-query-v3.ps1','check-event-time-v3.ps1')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $kit $name)
}
Copy-Item -LiteralPath $tool -Destination (Join-Path $kit 'Sysmon64.exe')
Copy-Item -LiteralPath (Join-Path $project 'guest-kit-v2\Eula.txt') -Destination (Join-Path $kit 'Eula.txt')
$launcher = "@echo off`r`npowershell.exe -NoProfile -ExecutionPolicy Bypass -File `"%~dp0guest-install-and-smoke-v3.ps1`"`r`nif errorlevel 1 exit /b 1`r`n"
[IO.File]::WriteAllText((Join-Path $kit 'run.cmd'), $launcher, [Text.Encoding]::ASCII)
$readme = @'
PEGuard benign self-test v3
Use PEGuard-Isolated, with network, host shares, clipboard and drag/drop disabled.
Open 64-bit Windows PowerShell as administrator inside the guest, then run D:\run.cmd
(replace D: with the actual CD letter).
v3 uses local DateTime values in Get-WinEvent queries while manifests retain UTC.
Only prints markers and opens/closes a marker in Notepad. No malware execution.
Existing Sysmon configuration is preserved. Installation is skipped if present.
The new run directory contains capture-status.json for diagnostic failures.
Send peguard-selftest.zip (events.xml and run-manifest.json only) for host verification.
Capture ready does not mean host verification passed.
'@
[IO.File]::WriteAllText((Join-Path $kit 'README.txt'), $readme, [Text.Encoding]::ASCII)
$files = @(Get-ChildItem -LiteralPath $kit -File | Sort-Object Name | ForEach-Object {
    [ordered]@{name=$_.Name; size=$_.Length; sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
})
$manifest = [ordered]@{
    schema_version=3; purpose='benign VMware guest Sysmon self-test; local-time query fix'
    sysmon_version=(Get-Item -LiteralPath $tool).VersionInfo.FileVersion
    sysmon_signature=$signature.Status.ToString(); sysmon_signer=$signature.SignerCertificate.Subject
    files=$files
}
$manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $kit 'kit-manifest.json') -Encoding utf8
& (Join-Path $PSScriptRoot 'build-guest-iso.ps1') -SourceDirectory $kit -OutputPath $iso
[IO.File]::Copy($iso, $cloneIso, $false)
$digest = (Get-FileHash -LiteralPath $iso -Algorithm SHA256).Hash.ToLowerInvariant()
if ((Get-FileHash -LiteralPath $cloneIso -Algorithm SHA256).Hash.ToLowerInvariant() -ne $digest) {
    throw 'Copied ISO checksum mismatch.'
}
$report = [ordered]@{
    time_utc=[DateTime]::UtcNow.ToString('o'); iso=$iso; clone_iso=$cloneIso
    iso_sha256=$digest; iso_size=(Get-Item -LiteralPath $iso).Length
    status='prepared; guest CD switch and v3 execution pending user action'
    vmx_modified=$false; guest_executed=$false; snapshot_restored=$false
    source_files=$files
}
$results = Join-Path $project 'results\dynamic-v3'
$null = New-Item -ItemType Directory -Path $results -Force
$report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $results 'deployment.json') -Encoding utf8
Write-Output "Prepared $cloneIso"
Write-Output "SHA256=$digest"
