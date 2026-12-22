param([string]$OutputRoot = 'C:\PEGuardSelfTest')
$ErrorActionPreference = 'Stop'

# This entry point installs a driver only inside the intended VMware guest.
$machine = Get-CimInstance -ClassName Win32_ComputerSystem
if ($machine.Manufacturer -notlike '*VMware*' -or $machine.Model -notlike '*VMware*') {
    throw 'Guest-only tool: run inside the isolated VMware Windows VM, not on the host.'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open an elevated Windows PowerShell inside the guest.'
}
if (-not [Environment]::Is64BitProcess) {
    throw 'Use 64-bit Windows PowerShell (without x86) as administrator.'
}
if (@(Get-NetAdapter | Where-Object Status -eq 'Up').Count -gt 0) {
    throw 'Disconnect the virtual network before running this self-test.'
}
$sysmon = Join-Path $PSScriptRoot 'Sysmon64.exe'
$signature = Get-AuthenticodeSignature -LiteralPath $sysmon
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notlike '*O=Microsoft Corporation*') {
    throw 'Bundled Sysmon64.exe does not have a valid Microsoft signature.'
}
$service = Get-Service -Name 'Sysmon64','Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $service) {
    & $sysmon -accepteula -i
    if ($LASTEXITCODE -ne 0) { throw "Sysmon install failed: $LASTEXITCODE" }
} elseif ($service.Status -ne 'Running') {
    Start-Service -Name $service.Name
}
# Existing Sysmon filtering/configuration is preserved.
& (Join-Path $PSScriptRoot 'guest-sysmon-smoke-v3.ps1') -OutputRoot $OutputRoot
