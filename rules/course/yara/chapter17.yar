import "pe"

rule PMA_Lab17_01_Timed_Service_Indicators : course chapter17 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "http://www.malwareanalysisbook.com" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("kernel32.dll", "CreateWaitableTimerA") and
        pe.imports("advapi32.dll", "CreateServiceA") and
        pe.imports("wininet.dll", "InternetOpenUrlA")
}

rule PMA_Lab17_02_Xdoors_Variant_Indicators : course chapter17 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "[This is RDO]newsnews.practicalmalwareanalysis.com" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and pe.is_dll() and all of them and
        pe.exports("InstallRT") and pe.exports("StartEXS") and pe.number_of_sections > 3 and
        pe.sections[3].name == "xdoors_d"
}

rule PMA_Lab17_03_DeviceClasses_Resource_Indicators : course chapter17 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses" ascii
        $indicator_2 = "\\svchost.exe" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("advapi32.dll", "RegEnumKeyExA") and
        pe.imports("kernel32.dll", "SetThreadContext") and
        pe.imports("kernel32.dll", "ReadProcessMemory")
}
