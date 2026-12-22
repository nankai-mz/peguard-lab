import "pe"

rule PMA_Lab09_DLL1_Companion_Indicators : course chapter9 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
    strings:
        $module = "DLL1.dll" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and pe.is_dll() and
        $module and pe.exports("DLL1Print")
}

rule PMA_Lab09_DLL2_Companion_Indicators : course chapter9 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
    strings:
        $module = "DLL2.dll" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and pe.is_dll() and
        $module and pe.exports("DLL2Print") and pe.exports("DLL2ReturnJ")
}

rule PMA_Lab09_DLL3_Companion_Indicators : course chapter9 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
    strings:
        $module = "DLL3.dll" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and pe.is_dll() and
        $module and pe.exports("DLL3GetStructure") and pe.exports("DLL3Print")
}

rule PMA_Lab09_02_Import_Layout_Indicators : course chapter9 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        pe.number_of_sections == 3 and pe.sections[0].name == ".text" and
        pe.sections[0].virtual_size == 11366 and
        pe.imports("ws2_32.dll", "WSASocketA") and
        pe.imports("ws2_32.dll", "gethostbyname") and
        pe.imports("kernel32.dll", "CreateProcessA")
}

rule PMA_Lab09_03_Companion_Imports_Indicators : course chapter9 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $module = "DLL3.dll" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        $module and pe.imports("dll1.dll", "DLL1Print") and
        pe.imports("dll2.dll", "DLL2ReturnJ") and
        pe.imports("netapi32.dll", "NetScheduleJobAdd")
}
