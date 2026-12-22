param(
    [string]$OutputPath = 'C:\peguard-sysmon-events.xml'
)

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell inside the isolated guest.'
}

$sysmon = Join-Path $PSScriptRoot 'Sysmon64.exe'
$signature = Get-AuthenticodeSignature -LiteralPath $sysmon
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notlike '*O=Microsoft Corporation*') {
    throw 'Sysmon64.exe does not have a valid Microsoft signature.'
}

$service = Get-Service -Name 'Sysmon64','Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $service) {
    & $sysmon -accepteula -i
    if ($LASTEXITCODE -ne 0) { throw "Sysmon installation failed with exit code $LASTEXITCODE" }
} elseif ($service.Status -ne 'Running') {
    Start-Service -Name $service.Name -ErrorAction Stop
}
$logName = 'Microsoft-Windows-Sysmon/Operational'
if (-not (Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue)) {
    throw 'Sysmon Operational log is unavailable after installation.'
}
& (Join-Path $PSScriptRoot 'guest-sysmon-smoke.ps1') -OutputPath $OutputPath
