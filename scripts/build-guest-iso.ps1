param(
    [Parameter(Mandatory=$true)][string]$SourceDirectory,
    [Parameter(Mandatory=$true)][string]$OutputPath
)
$ErrorActionPreference = 'Stop'

$source = (Resolve-Path -LiteralPath $SourceDirectory -ErrorAction Stop).Path
if (-not (Test-Path -LiteralPath $source -PathType Container)) { throw 'SourceDirectory must be a directory.' }
$output = [IO.Path]::GetFullPath($OutputPath)
if (Test-Path -LiteralPath $output) { throw 'OutputPath already exists.' }
if ($output.StartsWith($source + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputPath must be outside SourceDirectory.'
}

$image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$image.FileSystemsToCreate = 3 # ISO9660 + Joliet
$image.VolumeName = 'PEGUARD_TOOLS'
$image.Root.AddTree($source, $false)
$result = $image.CreateResultImage()
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class PEGuardIsoWriter {
    public static void Save(object imageStream, string path) {
        IStream input = (IStream)imageStream;
        using (FileStream output = File.Create(path)) {
            byte[] buffer = new byte[1024 * 1024];
            IntPtr countPointer = Marshal.AllocHGlobal(4);
            try {
                int count;
                do {
                    Marshal.WriteInt32(countPointer, 0);
                    input.Read(buffer, buffer.Length, countPointer);
                    count = Marshal.ReadInt32(countPointer);
                    if (count > 0) output.Write(buffer, 0, count);
                } while (count > 0);
            } finally {
                Marshal.FreeHGlobal(countPointer);
            }
        }
    }
}
'@
[PEGuardIsoWriter]::Save($result.ImageStream, $output)
if ((Get-Item -LiteralPath $output).Length -ne ($result.TotalBlocks * $result.BlockSize)) {
    throw 'ISO byte length does not match IMAPI image size.'
}
Write-Output "Created $output ($($result.TotalBlocks) blocks)"
