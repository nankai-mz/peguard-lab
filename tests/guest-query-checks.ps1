param([Parameter(Mandatory=$true)][string]$ProjectRoot)
$ErrorActionPreference = 'Stop'
. (Join-Path $ProjectRoot 'scripts\sysmon-query-v3.ps1')
$global:PEGuardQueryTestState = [pscustomobject]@{ mode='events'; lastFilter=$null; disposals=0 }
function Get-WinEvent {
    param([hashtable]$FilterHashtable, [int]$MaxEvents, [string]$ErrorAction)
    $global:PEGuardQueryTestState.lastFilter = $FilterHashtable
    if ($global:PEGuardQueryTestState.mode -eq 'empty') {
        Write-Error 'No events' -ErrorId 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand' -ErrorAction Stop
    }
    if ($global:PEGuardQueryTestState.mode -eq 'denied') {
        Write-Error 'Denied' -ErrorId 'AccessDenied' -ErrorAction Stop
    }
    $record = [pscustomobject]@{RawXml='<Event><System><EventID>1</EventID></System></Event>'}
    $record | Add-Member -MemberType ScriptMethod -Name ToXml -Value { return $this.RawXml }
    $record | Add-Member -MemberType ScriptMethod -Name Dispose -Value { $global:PEGuardQueryTestState.disposals++ }
    return $record
}
function Assert-Check([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}
$start = [DateTimeOffset]::Parse('2026-10-12T10:00:00Z').UtcDateTime
$end = $start.AddSeconds(20)
$record = @(Get-PEGuardSysmonEvents -StartTime $start -EndTime $end -EventId 1)
Assert-Check ($record.Count -eq 1) 'Expected mock event.'
Assert-Check ($global:PEGuardQueryTestState.lastFilter.StartTime.Kind -eq [DateTimeKind]::Local) 'UTC time reached FilterHashtable without local conversion.'
Assert-Check ($global:PEGuardQueryTestState.lastFilter.EndTime.Kind -eq [DateTimeKind]::Local) 'UTC end time reached FilterHashtable without local conversion.'
Assert-Check ($global:PEGuardQueryTestState.lastFilter.StartTime.ToUniversalTime().Ticks -eq $start.Ticks) 'Start instant changed across timezone conversion.'
Assert-Check ($global:PEGuardQueryTestState.lastFilter.EndTime.ToUniversalTime().Ticks -eq $end.Ticks) 'End instant changed across timezone conversion.'
Assert-Check ($global:PEGuardQueryTestState.lastFilter.Id -eq 1) 'ProcessCreate filter was lost.'
Assert-Check ($start.Kind -eq [DateTimeKind]::Utc) 'Caller UTC time was modified.'
$global:PEGuardQueryTestState.mode = 'empty'
Assert-Check (@(Get-PEGuardSysmonEvents -StartTime $start -EndTime $end).Count -eq 0) 'Empty query did not return zero events.'
$global:PEGuardQueryTestState.mode = 'denied'
$caught = $false
try { Get-PEGuardSysmonEvents -StartTime $start -EndTime $end } catch { $caught = $_.FullyQualifiedErrorId -like 'AccessDenied,*' }
Assert-Check $caught 'An unexpected query failure was suppressed.'
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('PEGuardQueryTest_' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $temporary
try {
    $output = Join-Path $temporary 'events.xml'
    $global:PEGuardQueryTestState.mode = 'events'
    & (Join-Path $ProjectRoot 'scripts\export-sysmon-v3.ps1') -StartTime $start -EndTime $end -OutputPath $output
    [xml]$xml = Get-Content -LiteralPath $output -Raw
    Assert-Check ($xml.Events.Event.System.EventID -eq '1') 'Export XML is invalid.'
    Assert-Check ($global:PEGuardQueryTestState.disposals -eq 1) 'Export event record was not disposed.'
    $before = (Get-FileHash -LiteralPath $output).Hash
    $caught = $false
    try { & (Join-Path $ProjectRoot 'scripts\export-sysmon-v3.ps1') -StartTime $start -EndTime $end -OutputPath $output }
    catch { $caught = $_.Exception.Message -like '*never overwritten*' }
    Assert-Check $caught 'Existing export was not rejected.'
    Assert-Check ((Get-FileHash -LiteralPath $output).Hash -eq $before) 'Existing export changed.'
    $emptyOutput = Join-Path $temporary 'empty.xml'
    $global:PEGuardQueryTestState.mode = 'empty'
    $caught = $false
    try { & (Join-Path $ProjectRoot 'scripts\export-sysmon-v3.ps1') -StartTime $start -EndTime $end -OutputPath $emptyOutput }
    catch { $caught = $_.Exception.Message -like 'No Sysmon events*' }
    Assert-Check $caught 'Empty log was accepted.'
    Assert-Check (-not (Test-Path -LiteralPath $emptyOutput)) 'An empty successful export was written.'
    Assert-Check (@(Get-ChildItem -LiteralPath $temporary -Filter '*.tmp').Count -eq 0) 'Temporary XML was left behind.'
} finally {
    # The random directory is verified under the temp root before recursive cleanup.
    $absolute = [IO.Path]::GetFullPath($temporary)
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if (-not $absolute.StartsWith($tempRoot, [StringComparison]::OrdinalIgnoreCase)) { throw 'Cleanup path escaped temp directory.' }
    Remove-Item -LiteralPath $absolute -Recurse -Force
}
Write-Output ([ordered]@{
    scope='mock event query/export regression only; not guest execution'
    ps_version=$PSVersionTable.PSVersion.ToString(); timezone=[TimeZoneInfo]::Local.Id
    passed=$true; checks=@('UTC/local query normalization','empty query','unexpected error propagation','valid XML','overwrite refusal','empty export failure','temporary cleanup')
} | ConvertTo-Json -Depth 4)
