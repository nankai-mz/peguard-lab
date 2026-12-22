# Only copies the already generated benign self-test ZIP inside the VMware guest.
$ErrorActionPreference = 'Stop'
$machine = Get-CimInstance Win32_ComputerSystem
if ($machine.Manufacturer -notlike '*VMware*' -and $machine.Model -notlike '*VMware*') {
    throw 'Run this launcher inside PEGuard-Isolated, not on the host.'
}
if (@(Get-NetAdapter -ErrorAction Stop | Where-Object Status -eq 'Up').Count -gt 0) {
    throw 'Disconnect the guest virtual network before returning the self-test.'
}

$runId = 'c24b4df7bbc44f9e9de4cdf20b3732a6'
$sourcePath = "C:\PEGuardSelfTest\RUN_$runId\peguard-selftest.zip"
$destinationPath = '\\vmware-host\Shared Folders\PEGuardReturn\peguard-selftest.zip'
$item = Get-Item -LiteralPath $sourcePath
if ($item.PSIsContainer -or $item.Length -gt 101MB -or
    ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Unexpected source ZIP type or size.'
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($sourcePath)
try {
    $names = @($archive.Entries | ForEach-Object FullName | Sort-Object)
    if ($names.Count -ne 2 -or $names[0] -cne 'events.xml' -or $names[1] -cne 'run-manifest.json') {
        throw 'The ZIP must contain exactly events.xml and run-manifest.json at its root.'
    }
    if ($archive.GetEntry('events.xml').Length -gt 100MB -or
        $archive.GetEntry('run-manifest.json').Length -gt 64KB) {
        throw 'Self-test entry exceeds the size limit.'
    }
    $reader = [IO.StreamReader]::new($archive.GetEntry('run-manifest.json').Open())
    try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json }
    finally { $reader.Dispose() }
    if ($manifest.schema_version -ne 2 -or $manifest.source_kind -cne 'guest_sysmon_export' -or
        $manifest.run_id -cne $runId -or $manifest.collector_version -cne 'peguard-smoke-v3') {
        throw 'This ZIP is not the expected v3 guest self-test run.'
    }
} finally { $archive.Dispose() }

$sourceHash = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash
if (Test-Path -LiteralPath $destinationPath) {
    if ((Get-FileHash -LiteralPath $destinationPath -Algorithm SHA256).Hash -ne $sourceHash) {
        throw 'A different ZIP is already present in the return folder; it was not overwritten.'
    }
} else {
    # Exclusive creation prevents overwriting a file that appeared after Test-Path.
    [IO.File]::Copy($sourcePath, $destinationPath, $false)
}
if ((Get-FileHash -LiteralPath $destinationPath -Algorithm SHA256).Hash -ne $sourceHash -or
    (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash -ne $sourceHash) {
    throw 'The copied ZIP checksum does not match the source.'
}
Write-Output 'RETURN_OK'
Write-Output "RUN_ID=$runId"
Write-Output "ZIP_SHA256=$($sourceHash.ToLowerInvariant())"
Write-Output 'The host still needs to close the temporary share and verify the events.'
