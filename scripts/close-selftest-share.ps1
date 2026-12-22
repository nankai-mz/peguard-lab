#Requires -Version 7.0
# Close only the dedicated benign self-test return share. No guest credentials are needed.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$projectPath = Split-Path -Parent $PSScriptRoot
$clonePath = Join-Path (Split-Path -Parent $projectPath) 'VMs\PEGuard-Isolated'
$vmxPath = Join-Path $clonePath 'Win10-Malware-Lab.vmx'
$vmxAlias = 'D:\PEGuard-Isolated\Win10-Malware-Lab.vmx'
$inboxAlias = 'D:\PEGuard-Isolated\SelfTestReturn-c24b4df7'
$vmrunPath = 'D:\VMware\vmrun.exe'
$evidencePath = Join-Path $projectPath 'results\guest-selftest\transfer-c24b4df7'
$originalPath = Join-Path (Split-Path -Parent $projectPath) 'VMs\Win10-Malware-Lab\Win10-Malware-Lab.vmx'

$aliasTarget = [IO.Directory]::ResolveLinkTarget('D:\PEGuard-Isolated', $true)
if ($null -eq $aliasTarget -or $aliasTarget.FullName -ne $clonePath) {
    throw 'VM alias does not resolve to the intended workspace clone.'
}

function Read-Settings {
    $settings = @{}
    foreach ($line in [IO.File]::ReadAllLines($vmxPath)) {
        if ($line -match '^\s*([^#=]+?)\s*=\s*"([^"\r\n]*)"\s*$') {
            $key = $matches[1].Trim().ToLowerInvariant()
            if ($settings.ContainsKey($key)) { throw "Duplicate VMX setting: $key" }
            $settings[$key] = $matches[2]
        }
    }
    return $settings
}

function Assert-OtherIsolation($settings) {
    foreach ($key in $settings.Keys) {
        if ($key -match '^ethernet\d+\.present$' -and $settings[$key] -eq 'TRUE') {
            throw 'Unexpected enabled NIC; inspect before proceeding.'
        }
    }
    foreach ($key in @('isolation.tools.copy.disable', 'isolation.tools.paste.disable',
                      'isolation.tools.dnd.disable')) {
        if ($settings[$key] -ne 'TRUE') { throw "Unexpected isolation setting: $key" }
    }
}

$settings = Read-Settings
Assert-OtherIsolation $settings
if ($settings['isolation.tools.hgfs.disable'] -notin @('TRUE', 'FALSE')) {
    throw 'Unexpected HGFS setting; inspect before proceeding.'
}
$sharePresent = $settings['sharedfolder.maxnum'] -eq '1'
if ($sharePresent) {
    if ($settings['sharedfolder0.guestname'] -ne 'PEGuardReturn' -or
        $settings['sharedfolder0.hostpath'] -ne $inboxAlias) {
        throw 'Unexpected shared folder; refuse to modify it.'
    }
} elseif ($settings['sharedfolder.maxnum'] -ne '0') {
    throw 'Unexpected shared-folder count; refuse to modify it.'
}
$originalHashBefore = (Get-FileHash -LiteralPath $originalPath -Algorithm SHA256).Hash
$locks = @(Get-ChildItem -LiteralPath $clonePath -Filter '*.lck' -Force)
$cloneProcesses = @(Get-CimInstance Win32_Process -Filter "Name = 'vmware-vmx.exe'" | Where-Object {
    $null -ne $_.CommandLine -and
    ($_.CommandLine.IndexOf($vmxAlias, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
     $_.CommandLine.IndexOf($vmxPath, [StringComparison]::OrdinalIgnoreCase) -ge 0)
})
$cloneRunning = $cloneProcesses.Count -gt 0
if (-not $cloneRunning -and $locks.Count -gt 0) {
    throw 'Close the powered-off PEGuard-Isolated tab to release its configuration lock, then rerun.'
}

# VMware owns the running VMX; use its API instead of writing the file directly.
if ($cloneRunning) {
    & $vmrunPath -T ws disableSharedFolders $vmxAlias runtime
    if ($LASTEXITCODE -ne 0) { throw 'VMware failed to disable runtime sharing.' }
    & $vmrunPath -T ws writeVariable $vmxAlias runtimeConfig isolation.tools.hgfs.disable TRUE
    if ($LASTEXITCODE -ne 0) { throw 'Runtime sharing is disabled, but HGFS restoration failed.' }
    $runtimeHgfs = (& $vmrunPath -T ws readVariable $vmxAlias runtimeConfig isolation.tools.hgfs.disable | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $runtimeHgfs -ne 'TRUE') { throw 'Runtime HGFS isolation verification failed.' }
}
if ($sharePresent) {
    & $vmrunPath -T ws removeSharedFolder $vmxAlias PEGuardReturn
    if ($LASTEXITCODE -ne 0) { throw 'Sharing is disabled, but removing the mapping failed.' }
}

$after = Read-Settings
Assert-OtherIsolation $after
if ($after['sharedfolder.maxnum'] -ne '0') { throw 'Shared-folder removal verification failed.' }
$residualKeys = @($after.Keys | Where-Object { $_ -match '^sharedfolder\d+\.' })
if ($residualKeys.Count -gt 0) {
    if (@($residualKeys | Where-Object { $_ -notmatch '^sharedfolder0\.' }).Count -gt 0 -or
        $after['sharedfolder0.guestname'] -ne 'PEGuardReturn' -or
        $after['sharedfolder0.hostpath'] -ne $inboxAlias) {
        throw 'Unexpected residual shared-folder mapping; refuse to clean it.'
    }
}

# VMware may retain indexed keys after removeSharedFolder sets maxNum to zero.
# A normal shutdown is required to clean them without editing a live VMX.
if ($after['isolation.tools.hgfs.disable'] -eq 'FALSE' -or $residualKeys.Count -gt 0) {
    if ($cloneRunning) {
        & $vmrunPath -T ws stop $vmxAlias soft
        if ($LASTEXITCODE -ne 0) { throw 'Normal shutdown failed; sharing is already disabled.' }
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    while (@(Get-ChildItem -LiteralPath $clonePath -Filter '*.lck' -Force).Count -gt 0 -and
           [DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 500 }
    if (@(Get-ChildItem -LiteralPath $clonePath -Filter '*.lck' -Force).Count -gt 0 -or
        @(Get-ChildItem -LiteralPath $clonePath -Filter '*.vmss' -Force).Count -gt 0) {
        throw 'Close the powered-off PEGuard-Isolated tab, then rerun; configuration was not written.'
    }
    $beforeText = [IO.File]::ReadAllText($vmxPath)
    $afterText = $beforeText
    if ($after['isolation.tools.hgfs.disable'] -eq 'FALSE') {
        $pattern = '(?m)^(isolation\.tools\.hgfs\.disable\s*=\s*)"FALSE"(\r?)$'
        if ([regex]::Matches($beforeText, $pattern).Count -ne 1) { throw 'Expected one HGFS flag.' }
        $afterText = [regex]::Replace($beforeText, $pattern, '${1}"TRUE"${2}')
    }
    $afterText = [regex]::Replace($afterText, '(?im)^sharedFolder0\.[^\r\n]*(?:\r?\n|$)', '')
    $backupPath = Join-Path $evidencePath ('clone-before-return-cleanup-' + [guid]::NewGuid().ToString('N') + '.vmx')
    [IO.File]::Copy($vmxPath, $backupPath, $false)
    $temporaryPath = Join-Path $clonePath ('hgfs-restore-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($temporaryPath, $afterText, [Text.UTF8Encoding]::new($false))
        if (@(Get-ChildItem -LiteralPath $clonePath -Filter '*.lck' -Force).Count -gt 0 -or
            [IO.File]::ReadAllText($vmxPath) -cne $beforeText) { throw 'VM state changed during restoration.' }
        [IO.File]::Move($temporaryPath, $vmxPath, $true)
    } finally {
        if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath }
    }
}
$after = Read-Settings
Assert-OtherIsolation $after
if ($after['isolation.tools.hgfs.disable'] -ne 'TRUE') { throw 'HGFS isolation restoration failed.' }
if (@($after.Keys | Where-Object { $_ -match '^sharedfolder\d+\.' }).Count -gt 0) {
    throw 'Residual mapping cleanup verification failed.'
}
$originalHashAfter = (Get-FileHash -LiteralPath $originalPath -Algorithm SHA256).Hash
if ($originalHashAfter -ne $originalHashBefore) { throw 'Original VMX changed during closure.' }
$null = New-Item -ItemType Directory -Path $evidencePath -Force
[ordered]@{
    time_utc = [DateTime]::UtcNow.ToString('o')
    vmx = $vmxAlias
    share_name = 'PEGuardReturn'
    runtime_sharing_disabled = $true
    shared_folder_count = 0
    network_device_present = $false
    clipboard_dragdrop_hgfs_disabled = $true
    original_vmx_unchanged_during_closure = $true
    original_vmx_sha256 = $originalHashAfter.ToLowerInvariant()
    host_inbox_preserved = $true
    residual_mapping_keys_removed = @($residualKeys | Sort-Object)
    clone_left_powered_off = (@(Get-ChildItem -LiteralPath $clonePath -Filter '*.lck' -Force).Count -eq 0)
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $evidencePath 'closure.json') -Encoding utf8
Write-Output 'PEGuardReturn closed; network, clipboard, drag-and-drop and HGFS remain disabled.'
