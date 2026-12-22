[CmdletBinding()]
param(
    [string]$OfflineRoot = 'C:\PEGuardWork\offline-20261130-172456\PEGuardOffline',
    [string]$OutputRoot = (Join-Path $OfflineRoot 'project\results')
)

$ErrorActionPreference = 'Stop'
$machine = Get-CimInstance -ClassName Win32_ComputerSystem
if ($machine.Manufacturer -notlike '*VMware*' -or $machine.Model -notlike '*VMware*') {
    throw 'Run in the VMware guest.'
}
$nic = Get-NetAdapter -Name 'Ethernet0' -ErrorAction Stop
if ($nic.Status -notin @('Disconnected', 'Disabled') -or
    @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object Status -eq 'Up').Count) {
    throw 'Disconnect the guest virtual Ethernet adapter before collecting.'
}
. (Join-Path $PSScriptRoot 'sysmon-query-v3.ps1')

$python = Join-Path $OfflineRoot 'runtime\python.exe'
$powershellImage = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$rule = Join-Path $PSScriptRoot 'proc_creation_suspicious_powershell.yml'
$archivedXml = Join-Path $PSScriptRoot 'archived-benign-events.xml'
$archivedManifest = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'archived-benign-manifest.json') -Raw -Encoding utf8 |
    ConvertFrom-Json -AsHashtable -DateKind String
if ($archivedManifest.source_kind -ne 'existing_guest_capture' -or
    (Get-FileHash -LiteralPath $archivedXml -Algorithm SHA256).Hash -ne $archivedManifest.events_sha256) {
    throw 'The archived capture differs from its manifest.'
}

$runId = [Guid]::NewGuid().ToString('N')
$output = Join-Path ([IO.Path]::GetFullPath($OutputRoot)) "benign-association-$runId"
$null = New-Item -ItemType Directory -Path $output
$staticPath = Join-Path $output 'static.jsonl'
$eventsPath = Join-Path $output 'events.xml'
$manifestPath = Join-Path $output 'analysis-manifest.json'
$boundPath = Join-Path $output 'correlation.json'
$sharePath = Join-Path $output 'share-benign-association.json'
$report = [ordered]@{
    time_utc = [datetime]::UtcNow.ToString('o')
    scope = 'built-in Windows PowerShell benign association check'
    status = 'started'
    collector_sha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
}

try {
    $sampleSha = (Get-FileHash -LiteralPath $powershellImage -Algorithm SHA256).Hash.ToLowerInvariant()
    $report.sample_sha256 = $sampleSha
    $report.archived_sample_sha256 = $archivedManifest.sample_sha256
    & $python -B -I -X utf8 -m peguard scan $powershellImage --yara-group builtin --workers 1 --output $staticPath
    if ($LASTEXITCODE -ne 0) { throw "Static scan exited with $LASTEXITCODE." }
    $records = @(Get-Content -LiteralPath $staticPath -Encoding utf8 | ConvertFrom-Json -DateKind String)
    if ($records.Count -ne 1 -or $records[0].status -ne 'scanned' -or $records[0].sha256 -ne $sampleSha) {
        throw 'Expected one complete native PE scan matching the image SHA-256.'
    }
    $report.static_status = $records[0].status
    $report.static_verdict = $records[0].verdict

    if ($sampleSha -eq $archivedManifest.sample_sha256 -and $powershellImage -eq $archivedManifest.guest_image) {
        $report.capture_mode = 'archived_benign_capture'
        Copy-Item -LiteralPath $archivedXml -Destination $eventsPath
        if ((Get-FileHash -LiteralPath $eventsPath -Algorithm SHA256).Hash -ne $archivedManifest.events_sha256) {
            throw 'The local copy of the archived capture failed SHA-256 verification.'
        }
        $manifest = [ordered]@{
            schema_version = 1; source_kind = 'existing_guest_capture'; run_id = $archivedManifest.run_id
            sample_sha256 = $sampleSha; guest_image = $archivedManifest.guest_image
            computer_name = $archivedManifest.computer_name; root_process_guid = $archivedManifest.root_process_guid
            start_utc = $archivedManifest.start_utc; end_utc = $archivedManifest.end_utc
        }
    } else {
        $report.capture_mode = 'fresh_benign_capture'
        $logName = 'Microsoft-Windows-Sysmon/Operational'
        $channel = Get-WinEvent -ListLog $logName -ErrorAction Stop
        if (-not $channel.IsEnabled) { throw 'The existing Sysmon channel is disabled.' }
        $marker = "PEGUARD_BENIGN_ASSOCIATION_$runId"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output '$marker'"))
        $start = [datetime]::UtcNow.AddSeconds(-2)
        $process = Start-Process -FilePath $powershellImage -ArgumentList @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded) -PassThru -WindowStyle Hidden
        $rootPid = $process.Id
        try {
            if (-not $process.WaitForExit(10000)) { $process.Kill(); throw 'The benign marker process timed out.' }
            if ($process.ExitCode -ne 0) { throw "The benign marker process exited with $($process.ExitCode)." }
        } finally { $process.Dispose() }

        $root = $null
        $deadline = [datetime]::UtcNow.AddSeconds(12)
        do {
            $end = [datetime]::UtcNow
            $events = @(Get-PEGuardSysmonEvents -StartTime $start -EndTime $end -EventId 1)
            try {
                foreach ($event in $events) {
                    [xml]$xml = $event.ToXml()
                    $fields = @{}
                    foreach ($item in $xml.Event.EventData.Data) { $fields[[string]$item.Name] = $item.InnerText }
                    if ($fields.ProcessId -ne [string]$rootPid -or $fields.Image -ne $powershellImage -or
                        ([string]$fields.CommandLine).IndexOf($encoded, [StringComparison]::Ordinal) -lt 0) { continue }
                    if ($null -ne $root) { throw 'More than one process event matched the benign marker.' }
                    $root = @{ guid = $fields.ProcessGuid; computer = [string]$xml.Event.System.Computer; hashes = $fields.Hashes }
                }
            } finally { foreach ($event in $events) { $event.Dispose() } }
            if ($null -eq $root) { Start-Sleep -Milliseconds 400 }
        } while ($null -eq $root -and [datetime]::UtcNow -lt $deadline)
        if ($null -eq $root) { throw 'The existing Sysmon channel did not record the benign process creation event.' }
        if ("SHA256=$sampleSha" -notin ($root.hashes -split ',' | ForEach-Object Trim)) {
            throw 'The benign process event lacks the matching SHA-256. Check the existing Sysmon configuration.'
        }
        & (Join-Path $PSScriptRoot 'export-sysmon-v3.ps1') -StartTime $start -EndTime $end -OutputPath $eventsPath
        $manifest = [ordered]@{
            schema_version = 1; source_kind = 'guest_sysmon_analysis'; run_id = $runId
            sample_sha256 = $sampleSha; guest_image = $powershellImage
            computer_name = $root.computer; root_process_guid = $root.guid
            start_utc = $start.ToString('o'); end_utc = $end.ToString('o')
        }
    }

    if ((Get-FileHash -LiteralPath $powershellImage -Algorithm SHA256).Hash -ne $sampleSha) {
        throw 'The Windows PowerShell image changed during collection.'
    }
    $manifest.events_sha256 = (Get-FileHash -LiteralPath $eventsPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest.static_results_sha256 = (Get-FileHash -LiteralPath $staticPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifestPath -Encoding utf8
    $null = & $python -B -I -X utf8 -m peguard correlate --events $eventsPath --analysis-manifest $manifestPath --scan-results $staticPath --rule $rule --output $boundPath
    $exitCode = $LASTEXITCODE
    if (-not (Test-Path -LiteralPath $boundPath)) { throw "Correlation exited with $exitCode without a report." }
    $bound = Get-Content -LiteralPath $boundPath -Encoding utf8 -Raw | ConvertFrom-Json -DateKind String
    $report.source_kind = $bound.source_kind
    $report.association_status = $bound.association_status
    $report.correlation_exit_code = $exitCode
    $report.root_process_guid = $bound.root_process_guid
    $report.root_event_record_id = @($bound.process_tree | Where-Object is_root | Select-Object -ExpandProperty event_record_id)
    $report.associated_sigma_hits = @($bound.associated_sigma_matches | Select-Object rule_id,event_record_id,event_id,scope)
    $report.events_sha256 = $manifest.events_sha256
    $report.static_results_sha256 = $manifest.static_results_sha256
    $report.automatic_action = $bound.automatic_action
    $report.issues = @($bound.issues)
    $expected = @($report.associated_sigma_hits | Where-Object {
        $_.rule_id -eq '63148151-2c1d-4f11-a499-e8ad71b4a688' -and $_.event_id -eq 1 -and $_.scope -eq 'root'
    })
    if ($exitCode -ne 0 -or $bound.association_status -ne 'bound' -or $report.root_event_record_id.Count -ne 1 -or
        $expected.Count -ne 1 -or $expected[0].event_record_id -ne $report.root_event_record_id[0] -or
        $bound.automatic_action -ne 'none') {
        throw 'The correlation did not pass the real benign association acceptance checks.'
    }
    $report.status = 'passed'
} catch {
    $report.status = 'failed'
    $report.error = $_.Exception.Message
    throw
} finally {
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $sharePath -Encoding utf8
    Write-Output "Share report: $sharePath"
}
