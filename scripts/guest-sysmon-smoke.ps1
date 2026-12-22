param(
    [Parameter(Mandatory=$true)][string]$OutputPath
)

$logName = 'Microsoft-Windows-Sysmon/Operational'
if (-not (Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue)) {
    throw 'Sysmon Operational log is unavailable. Install and configure Sysmon in this guest first.'
}

$start = (Get-Date).AddSeconds(-5)
$process = Start-Process -FilePath "$env:WINDIR\System32\notepad.exe" -PassThru
try {
    Start-Sleep -Seconds 3
} finally {
    if (-not $process.HasExited) { Stop-Process -Id $process.Id -ErrorAction SilentlyContinue }
}
$end = (Get-Date).AddSeconds(5)
& (Join-Path $PSScriptRoot 'export-sysmon.ps1') -StartTime $start -EndTime $end -OutputPath $OutputPath
Write-Output "Exported Sysmon events to $OutputPath"
