/* Practical Malware Analysis, Chapter_1L: original files, YARA >= 4.1.
   Static file detection only. Packed-file signatures are sample-specific.
   No exact filesize, timestamp, filename, or whole-file hash in conditions.
   This raw-header guard is cheaper but less complete than pe.is_pe.
*/

private rule PMA_PE32_File
{
    condition:
        filesize >= 512 and filesize <= 2MB and
        uint16(0) == 0x5A4D and
        uint32(0x3C) <= filesize - 256 and
        uint32(uint32(0x3C)) == 0x00004550 and
        uint16(uint32(0x3C) + 4) == 0x014C and
        uint16(uint32(0x3C) + 24) == 0x010B
}

rule PMA_Lab01_01_EXE : pma chapter1 file
{
    meta:
        description = "Lab01-01 EXE: kerne132 impersonation and file-copy APIs"
        sample = "Lab01-01.exe"
        scope = "Original teaching sample and files retaining these features"
    strings:
        $path = "C:\\windows\\system32\\kerne132.dll" ascii
        $copy = "CopyFileA" ascii fullword
        $find = "FindFirstFileA" ascii fullword
    condition:
        PMA_PE32_File and
        (uint16(uint32(0x3C) + 22) & 0x2000) == 0 and
        all of them
}

rule PMA_Lab01_01_DLL : pma chapter1 file
{
    meta:
        description = "Lab01-01 DLL: mutex marker, loopback address and socket library"
        sample = "Lab01-01.dll"
        scope = "Original teaching sample; loopback address is not public C2"
    strings:
        $mutex = "SADFHUHF" ascii
        $address = "127.26.152.13" ascii
        $socket = "WS2_32.dll" ascii fullword
    condition:
        PMA_PE32_File and
        (uint16(uint32(0x3C) + 22) & 0x2000) != 0 and
        all of them
}

rule PMA_Lab01_02_UPX : pma chapter1 packed file
{
    meta:
        description = "Lab01-02 original UPX file: service marker and packed payload fragment"
        sample = "Lab01-02.exe"
        scope = "Packed sample fingerprint; UPX alone is not malware evidence"
    strings:
        $service = "MalService" ascii
        $payload = { 56 24 BB 3F D6 3D FF 08 28 B7 75 2B 57 8B 3D 30 }
    condition:
        PMA_PE32_File and
        (uint16(uint32(0x3C) + 22) & 0x2000) == 0 and
        uint16(uint32(0x3C) + 6) == 3 and
        uint32(uint32(0x3C) + 24 + uint16(uint32(0x3C) + 20)) == 0x30585055 and
        uint32(uint32(0x3C) + 28 + uint16(uint32(0x3C) + 20)) == 0 and
        all of them
}

rule PMA_Lab01_03_FSG : pma chapter1 packed file
{
    meta:
        description = "Lab01-03 original FSG file: unpacker code and distinct compressed payload"
        sample = "Lab01-03.exe"
        scope = "Packed sample fingerprint; not a general FSG or malware detector"
    strings:
        $unpacker = { 02 D2 75 05 8A 16 46 12 D2 C3 FC B2 80 A4 6A 02 5B FF 14 24 }
        $payload = { 49 2A 47 39 3E 8A CC 01 7B 2A 54 08 30 6C 04 0C }
        $api = "GetProcAddress" ascii fullword
    condition:
        PMA_PE32_File and
        (uint16(uint32(0x3C) + 22) & 0x2000) == 0 and
        uint16(uint32(0x3C) + 6) == 3 and
        all of them
}

rule PMA_Lab01_04_Dropper : pma chapter1 file
{
    meta:
        description = "Lab01-04: system updater path, temporary name and embedded download URL"
        sample = "Lab01-04.exe"
        scope = "Original resource-containing teaching sample"
    strings:
        $target = "\\system32\\wupdmgr.exe" ascii
        $temp = "\\winup.exe" ascii
        $url = "http://www.practicalmalwareanalysis.com/updater.exe" ascii
    condition:
        PMA_PE32_File and
        (uint16(uint32(0x3C) + 22) & 0x2000) == 0 and
        all of them
}
