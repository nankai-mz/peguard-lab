param(
    [Parameter(Mandatory=$true)][datetime]$StartTime,
    [Parameter(Mandatory=$true)][datetime]$EndTime,
    [Parameter(Mandatory=$true)][string]$OutputPath
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'sysmon-query-v3.ps1')
$output = [IO.Path]::GetFullPath($OutputPath)
if ([IO.Path]::GetExtension($output) -ne '.xml' -or (Test-Path -LiteralPath $output)) {
    throw 'Choose a new XML output file; existing files are never overwritten.'
}
$events = @(Get-PEGuardSysmonEvents -StartTime $StartTime -EndTime $EndTime)
if ($events.Count -eq 0) { throw 'No Sysmon events in this window. See capture-status.json and recent Sysmon events.' }
$temporary = $output + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
$settings = [Xml.XmlWriterSettings]::new()
$settings.Encoding = [Text.UTF8Encoding]::new($false)
$settings.Indent = $true
try {
    $writer = [Xml.XmlWriter]::Create($temporary, $settings)
    try {
        $writer.WriteStartDocument()
        $writer.WriteStartElement('Events')
        foreach ($eventRecord in $events) { $writer.WriteRaw($eventRecord.ToXml()) }
        $writer.WriteEndElement()
        $writer.WriteEndDocument()
    } finally { $writer.Dispose() }
    # File.Move refuses an existing destination, including a race after validation.
    [IO.File]::Move($temporary, $output)
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
    foreach ($eventRecord in $events) { $eventRecord.Dispose() }
}
