#Requires -Version 7.0
# Prepare new read-only media with a double-click launcher; never modify a VMX.
$ErrorActionPreference = 'Stop'
$projectPath = Split-Path -Parent $PSScriptRoot
$kitPath = Join-Path $projectPath 'guest-return-kit'
$isoPath = Join-Path $projectPath 'guest-return-kit.iso'
$clonePath = Join-Path (Split-Path -Parent $projectPath) 'VMs\PEGuard-Isolated'
$cloneIso = Join-Path $clonePath 'guest-return-kit.iso'
foreach ($path in @($kitPath, $isoPath, $cloneIso)) {
    if (Test-Path -LiteralPath $path) { throw "Immutable output already exists: $path" }
}
if (-not (Test-Path -LiteralPath (Join-Path $clonePath 'Win10-Malware-Lab.vmx'))) {
    throw 'Expected workspace clone is missing.'
}
$null = New-Item -ItemType Directory -Path $kitPath
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'guest-return-selftest.ps1') -Destination $kitPath
$launcher = @'
@echo off
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0guest-return-selftest.ps1"
set "RETURN_CODE=%ERRORLEVEL%"
echo.
if not "%RETURN_CODE%"=="0" echo RETURN_FAILED - keep the full error for host diagnosis.
pause
exit /b %RETURN_CODE%
'@
[IO.File]::WriteAllText((Join-Path $kitPath 'return.cmd'), ($launcher -replace '\r?\n', "`r`n") + "`r`n", [Text.Encoding]::ASCII)
$readme = @'
Open this CD inside PEGuard-Isolated, then double-click return.cmd.
No administrator prompt or typed path is required.
Only copies the existing v3 benign self-test ZIP to the dedicated PEGuardReturn share.
No samples are executed. No Sysmon reinstallation or self-test rerun occurs.
Keep the network disconnected. RETURN_OK means copy completed, not host acceptance.
'@
[IO.File]::WriteAllText((Join-Path $kitPath 'README.txt'), $readme, [Text.Encoding]::ASCII)
$files = @(Get-ChildItem -LiteralPath $kitPath -File | Sort-Object Name | ForEach-Object {
    [ordered]@{name=$_.Name; size=$_.Length; sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
})
[ordered]@{schema_version=1;purpose='double-click return of an existing benign Sysmon self-test ZIP';files=$files} |
    ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $kitPath 'kit-manifest.json') -Encoding utf8
& (Join-Path $PSScriptRoot 'build-guest-iso.ps1') -SourceDirectory $kitPath -OutputPath $isoPath
[IO.File]::Copy($isoPath, $cloneIso, $false)
$hash = (Get-FileHash -LiteralPath $isoPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ((Get-FileHash -LiteralPath $cloneIso -Algorithm SHA256).Hash.ToLowerInvariant() -ne $hash) {
    throw 'Copied ISO checksum mismatch.'
}
$evidencePath = Join-Path $projectPath 'results\guest-selftest\transfer-c24b4df7'
$null = New-Item -ItemType Directory -Path $evidencePath -Force
[ordered]@{time_utc=[DateTime]::UtcNow.ToString('o');iso=$cloneIso;iso_sha256=$hash;iso_size=(Get-Item -LiteralPath $isoPath).Length;files=$files;vmx_modified=$false;guest_execution_verified=$false} |
    ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidencePath 'return-kit-build.json') -Encoding utf8
Write-Output "RETURN_ISO=$cloneIso"
Write-Output "SHA256=$hash"
