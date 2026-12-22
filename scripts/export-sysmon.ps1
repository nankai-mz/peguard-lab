param(
    [Parameter(Mandatory=$true)][datetime]$StartTime,
    [Parameter(Mandatory=$true)][datetime]$EndTime,
    [Parameter(Mandatory=$true)][string]$OutputPath
)

if ($EndTime -le $StartTime) { throw 'EndTime must be later than StartTime.' }
$settings = [System.Xml.XmlWriterSettings]::new()
$settings.Encoding = [System.Text.UTF8Encoding]::new($false)
$settings.Indent = $true
$writer = [System.Xml.XmlWriter]::Create($OutputPath, $settings)
try {
    $writer.WriteStartDocument()
    $writer.WriteStartElement('Events')
    Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-Sysmon/Operational'
        StartTime = $StartTime
        EndTime = $EndTime
    } -ErrorAction Stop | ForEach-Object { $writer.WriteRaw($_.ToXml()) }
    $writer.WriteEndElement()
    $writer.WriteEndDocument()
} finally {
    $writer.Dispose()
}
