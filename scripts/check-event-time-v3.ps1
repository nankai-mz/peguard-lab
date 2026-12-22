param([string]$LogName = 'System', [string]$OutputPath)
# Read-only comparison against an existing event; no service/VM changes.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'sysmon-query-v3.ps1')
$latest = Get-WinEvent -LogName $LogName -MaxEvents 1
try {
    $start = $latest.TimeCreated.AddSeconds(-2)
    $end = $latest.TimeCreated.AddSeconds(2)
    $comparisons = @()
    foreach ($method in @('local_direct','utc_direct_v2','local_normalized_v3')) {
        $records = @()
        try {
            if ($method -eq 'local_normalized_v3') {
                $records = @(Get-PEGuardSysmonEvents -LogName $LogName -StartTime $start.ToUniversalTime() -EndTime $end.ToUniversalTime())
            } else {
                $queryStart = $start
                $queryEnd = $end
                if ($method -eq 'utc_direct_v2') {
                    $queryStart = $start.ToUniversalTime()
                    $queryEnd = $end.ToUniversalTime()
                }
                $records = @(Get-WinEvent -FilterHashtable @{LogName=$LogName; StartTime=$queryStart; EndTime=$queryEnd} -MaxEvents 100001 -ErrorAction Stop)
            }
            $comparisons += [ordered]@{ method=$method; target_found=($latest.RecordId -in $records.RecordId); count=$records.Count }
        } catch {
            $comparisons += [ordered]@{ method=$method; target_found=$false; count=0; error_id=$_.FullyQualifiedErrorId }
        } finally { foreach ($record in $records) { $record.Dispose() } }
    }
    $report = [ordered]@{
        source_kind='host_readonly_event_query_comparison'
        ps_version=$PSVersionTable.PSVersion.ToString(); timezone=[TimeZoneInfo]::Local.Id
        target_record_id=$latest.RecordId; target_local=$latest.TimeCreated.ToString('o')
        target_utc=$latest.TimeCreated.ToUniversalTime().ToString('o'); comparisons=$comparisons
        scope='existing host event only; not a guest Sysmon capture'
    }
    $json = $report | ConvertTo-Json -Depth 6
    if ($OutputPath) { $json | Set-Content -LiteralPath $OutputPath -Encoding UTF8 }
    Write-Output $json
    if (-not $comparisons[0].target_found -or -not $comparisons[2].target_found) { exit 1 }
} finally { $latest.Dispose() }
