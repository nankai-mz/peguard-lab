# Shared by the collector and exporter. Windows PowerShell 5.1 must receive
# local DateTime values in FilterHashtable; the manifest remains UTC.
function Get-PEGuardSysmonEvents {
    param(
        [Parameter(Mandatory=$true)][datetime]$StartTime,
        [Parameter(Mandatory=$true)][datetime]$EndTime,
        [string]$LogName = 'Microsoft-Windows-Sysmon/Operational',
        [ValidateRange(0,65535)][int]$EventId = 0
    )
    if ($StartTime.Kind -eq [DateTimeKind]::Unspecified -or $EndTime.Kind -eq [DateTimeKind]::Unspecified) {
        throw 'Query times must identify their time zone (Local or UTC).'
    }
    $startUtc = $StartTime.ToUniversalTime()
    $endUtc = $EndTime.ToUniversalTime()
    if ($endUtc -le $startUtc -or ($endUtc - $startUtc).TotalSeconds -gt 300) {
        throw 'Query window must be positive and within five minutes.'
    }
    $filter = @{
        LogName=$LogName
        StartTime=$startUtc.ToLocalTime()
        EndTime=$endUtc.ToLocalTime()
    }
    if ($EventId -gt 0) { $filter.Id = $EventId }
    try {
        $records = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 100001 -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*' -or
            $_.FullyQualifiedErrorId -eq 'NoMatchingEventsFound') {
            return @()
        }
        throw
    }
    if ($records.Count -gt 100000) { throw 'Query exceeds the 100000 event limit; no partial export is permitted.' }
    return $records
}
