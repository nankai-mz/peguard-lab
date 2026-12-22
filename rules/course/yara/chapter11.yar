import "pe"

rule PMA_Lab11_01_Winlogon_Indicators : course chapter11 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "\\msgina32.dll" ascii
        $indicator_2 = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("advapi32.dll", "RegSetValueExA") and pe.imports("kernel32.dll", "FindResourceA")
}

rule PMA_Lab11_02_Spoolvxx_Indicators : course chapter11 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "\\spoolvxx32.dll" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and pe.is_dll() and all of them and
        pe.imports("advapi32.dll", "RegSetValueExA") and pe.exports("installer")
}

rule PMA_Lab11_03_Keyboard_DLL_Indicators : course chapter11 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "\\System32\\kernel64x.dll" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and pe.is_dll() and all of them and
        pe.imports("user32.dll", "GetAsyncKeyState") and pe.exports("zzz69806582")
}

rule PMA_Lab11_03_Companion_EXE_Indicators : course chapter11 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "Lab11-03.dll" ascii
        $indicator_2 = "\\System32\\inet_epar32.dll" ascii
        $indicator_3 = "cisvc.exe" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("kernel32.dll", "MapViewOfFile")
}
