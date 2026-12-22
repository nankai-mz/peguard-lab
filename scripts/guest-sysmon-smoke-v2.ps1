param([string]$OutputRoot = 'C:\PEGuardSelfTest')
$ErrorActionPreference = 'Stop'

$machine = Get-CimInstance -ClassName Win32_ComputerSystem
if ($machine.Manufacturer -notlike '*VMware*' -or $machine.Model -notlike '*VMware*') {
    throw 'Run only in the isolated VMware guest.'
}
if (@(Get-NetAdapter | Where-Object Status -eq 'Up').Count -gt 0) {
    throw 'The guest network must be disconnected.'
}
$logName = 'Microsoft-Windows-Sysmon/Operational'
$null = Get-WinEvent -ListLog $logName
$runId = [Guid]::NewGuid().ToString('N')
$markerPrefix = "PEGUARD_SMOKE_$runId"
$runDirectory = Join-Path ([IO.Path]::GetFullPath($OutputRoot)) "RUN_$runId"
if (Test-Path -LiteralPath $runDirectory) { throw 'Run directory already exists.' }
$null = New-Item -ItemType Directory -Path $runDirectory
$start = [datetime]::UtcNow.AddSeconds(-2)
$cases = @()
$powershellExe = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'

function Invoke-MarkerProcess([string]$CaseName, [string[]]$ProcessArguments) {
    $process = Start-Process -FilePath $powershellExe -ArgumentList $ProcessArguments -PassThru -WindowStyle Hidden
    $null = $process.Handle
    try {
        if (-not $process.WaitForExit(10000)) {
            $process.Kill()
            throw "$CaseName timed out."
        }
        $process.Refresh()
        if ($process.ExitCode -ne 0) { throw "$CaseName exited with $($process.ExitCode)." }
        return [ordered]@{ name=$CaseName; process_id=$process.Id }
    } finally {
        $process.Dispose()
    }
}

# Both PowerShell payloads only print unique text. No downloads or deletion.
$plain = "Write-Output '${markerPrefix}_PLAIN'"
$cases += Invoke-MarkerProcess 'plain_powershell' @('-NoProfile','-NonInteractive','-Command', $plain)
$encodedPayload = "Write-Output '${markerPrefix}_ENCODED'"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($encodedPayload))
$cases += Invoke-MarkerProcess 'encoded_powershell' @('-NoProfile','-NonInteractive','-EncodedCommand', $encoded)

$markerFile = Join-Path $runDirectory "${markerPrefix}_NOTEPAD.txt"
'Harmless PEGuard smoke-test marker.' | Set-Content -LiteralPath $markerFile -Encoding ASCII
$notepad = Start-Process -FilePath (Join-Path $env:WINDIR 'System32\notepad.exe') -ArgumentList ('"' + $markerFile + '"') -PassThru -WindowStyle Hidden
$null = $notepad.Handle
try {
    $cases += [ordered]@{name='notepad'; process_id=$notepad.Id}
    Start-Sleep -Seconds 2
    if (-not $notepad.HasExited) { $notepad.Kill(); $null = $notepad.WaitForExit(3000) }
} finally { $notepad.Dispose() }

# Give Sysmon up to ten seconds to publish the three process creation events.
$observed = @()
$deadline = [datetime]::UtcNow.AddSeconds(10)
do {
    $end = [datetime]::UtcNow
    $events = @(Get-WinEvent -FilterHashtable @{LogName=$logName; Id=1; StartTime=$start; EndTime=$end} -ErrorAction SilentlyContinue)
    $observed = @($events | ForEach-Object {
        [xml]$eventXml = $_.ToXml()
        $processIdField = $eventXml.Event.EventData.Data | Where-Object Name -eq 'ProcessId' | Select-Object -First 1
        if ($processIdField) { [int]$processIdField.InnerText }
    })
    $missing = @($cases | Where-Object { $_.process_id -notin $observed })
    if ($missing.Count -gt 0) { Start-Sleep -Milliseconds 500 }
} while ($missing.Count -gt 0 -and [datetime]::UtcNow -lt $deadline)

$end = [datetime]::UtcNow
$eventsPath = Join-Path $runDirectory 'events.xml'
& (Join-Path $PSScriptRoot 'export-sysmon-v2.ps1') -StartTime $start -EndTime $end -OutputPath $eventsPath
$sysmonTool = Join-Path $PSScriptRoot 'Sysmon64.exe'
$manifest = [ordered]@{
    schema_version=2; source_kind='guest_sysmon_export'; run_id=$runId
    computer_name=$env:COMPUTERNAME; manufacturer=$machine.Manufacturer; machine_model=$machine.Model
    start_utc=$start.ToString('o'); end_utc=$end.ToString('o'); log_name=$logName
    collector_version='peguard-smoke-v2'; collector_script_sha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
    sysmon_tool_version=(Get-Item -LiteralPath $sysmonTool).VersionInfo.FileVersion
    sysmon_tool_sha256=(Get-FileHash -LiteralPath $sysmonTool -Algorithm SHA256).Hash.ToLowerInvariant()
    events_sha256=(Get-FileHash -LiteralPath $eventsPath -Algorithm SHA256).Hash.ToLowerInvariant()
    observed_expected_processes=($missing.Count -eq 0); cases=$cases
}
$manifestPath = Join-Path $runDirectory 'run-manifest.json'
$manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
$zipPath = Join-Path $runDirectory 'peguard-selftest.zip'
Compress-Archive -LiteralPath $eventsPath,$manifestPath -DestinationPath $zipPath
Write-Output "RUN_ID=$runId"
Write-Output "RESULT_DIRECTORY=$runDirectory"
Write-Output "EXPORT_ZIP=$zipPath"
if ($missing.Count -gt 0) {
    Write-Warning 'Some expected process events were not collected. Check existing Sysmon filters; host verification will fail until corrected.'
} else {
    Write-Output 'Guest capture ready. Host verification is still required.'
}
