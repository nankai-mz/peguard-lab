param(
    [Parameter(Mandatory=$true)][datetime]$StartTime,
    [Parameter(Mandatory=$true)][datetime]$EndTime,
    [Parameter(Mandatory=$true)][string]$OutputPath
)
$ErrorActionPreference = 'Stop'
if ($EndTime -le $StartTime -or ($EndTime - $StartTime).TotalSeconds -gt 300) {
    throw 'Export window must be positive and within five minutes.'
}
$output = [IO.Path]::GetFullPath($OutputPath)
if ([IO.Path]::GetExtension($output) -ne '.xml' -or (Test-Path -LiteralPath $output)) {
    throw 'Choose a new XML output file; existing files are never overwritten.'
}
$events = @(Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-Sysmon/Operational'; StartTime=$StartTime; EndTime=$EndTime
})
if ($events.Count -eq 0) { throw 'No Sysmon events in this window.' }
$temporary = $output + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
$settings = [Xml.XmlWriterSettings]::new()
$settings.Encoding = [Text.UTF8Encoding]::new($false)
$settings.Indent = $true
$writer = [Xml.XmlWriter]::Create($temporary, $settings)
try {
    $writer.WriteStartDocument()
    $writer.WriteStartElement('Events')
    foreach ($eventRecord in $events) { $writer.WriteRaw($eventRecord.ToXml()) }
    $writer.WriteEndElement()
    $writer.WriteEndDocument()
} finally { $writer.Dispose() }
# File.Move refuses an existing destination, including a race after the check.
[IO.File]::Move($temporary, $output)
