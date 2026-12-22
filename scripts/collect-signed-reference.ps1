# Read only: do not execute, copy or quarantine the selected Windows binaries.
# A valid Microsoft signature is provenance evidence, not a malware-free guarantee.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(1,10000)][int]$MaxReferences = 128,
    [ValidateRange(1,10000)][int]$MaxCandidates = 192,
    [ValidateRange(1,512)][int]$MaxFileMiB = 8
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'Run this host collector in PowerShell 7.' }
if (-not $IsWindows) { throw 'This collector requires Windows.' }
$destination = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $destination) { throw 'Output directory already exists; choose a new directory.' }
$rows = [Collections.Generic.List[object]]::new()
$rejected = [Collections.Generic.List[object]]::new()
$systemDirectory = Join-Path $env:SystemRoot 'System32'
$candidates = Get-ChildItem -LiteralPath $systemDirectory -Filter '*.exe' -File |
    Where-Object { $_.Length -gt 0 -and $_.Length -le ($MaxFileMiB * 1MB) -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
    Sort-Object Name | Select-Object -First $MaxCandidates
foreach ($file in $candidates) {
    if ($rows.Count -ge $MaxReferences) { break }
    try {
        $before = Get-Item -LiteralPath $file.FullName
        $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notlike '*O=Microsoft Corporation*') {
            $rejected.Add([ordered]@{ path=$file.FullName; signature_status=[string]$signature.Status; reason='not a valid Microsoft-signed reference' })
            continue
        }
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $after = Get-Item -LiteralPath $file.FullName
        if ($before.Length -ne $after.Length -or $before.LastWriteTimeUtc -ne $after.LastWriteTimeUtc) { throw 'File changed during collection.' }
        $rows.Add([pscustomobject][ordered]@{
            path=$file.FullName; label='benign'; sha256=$hash; size_bytes=$after.Length
            signature_status=[string]$signature.Status; signer_subject=$signature.SignerCertificate.Subject
            signature_type=[string]$signature.SignatureType; file_version=$after.VersionInfo.FileVersion
            source_note='locally installed Microsoft-signed Windows reference; assumed benign for limited regression'
        })
    } catch { $rejected.Add([ordered]@{ path=$file.FullName; reason=$_.Exception.Message }) }
}
if ($rows.Count -eq 0) { throw 'No valid signed references found; no output created.' }
$null = New-Item -ItemType Directory -Path $destination
$rows | Export-Csv -LiteralPath (Join-Path $destination 'reference-manifest.csv') -NoTypeInformation -Encoding utf8BOM
$report = [ordered]@{
    time_utc=[DateTime]::UtcNow.ToString('o'); collector_sha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
    selection="first $MaxReferences valid Microsoft-signed .exe files ordered by name in $systemDirectory, size <= $MaxFileMiB MiB; inspect at most $MaxCandidates candidates"
    references=$rows.Count; bytes=($rows | Measure-Object size_bytes -Sum).Sum
    executed_files=0; copied_executables=0; host_security_settings_changed=$false
    label_scope='small local signed reference set, not the course benign dataset or a population FPR estimate'
    rejected=@($rejected)
}
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $destination 'collection.json') -Encoding utf8
Write-Output "Manifest: $(Join-Path $destination 'reference-manifest.csv'); files=$($rows.Count)"
