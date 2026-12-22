import "pe"

rule PMA_Lab10_01_RegWriter_Loader_Indicators : course chapter10 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $driver_path = "\\System32\\Lab10-01.sys" ascii nocase
        $version = "RegWriterApp Version 1.0" wide
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        all of them and pe.imports("advapi32.dll", "CreateServiceA") and
        pe.imports("advapi32.dll", "StartServiceA")
}

rule PMA_Lab10_01_RegWriter_Driver_Indicators : course chapter10 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $image_name = "Lab10-01.sys" wide fullword
        $registry_path = "\\Registry\\Machine\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall" wide nocase
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and
        all of them and pe.imports("ntoskrnl.exe", "RtlCreateRegistryKey") and
        pe.imports("ntoskrnl.exe", "RtlWriteRegistryValue")
}

rule PMA_Lab10_02_Embedded_Driver_Indicators : course chapter10 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $driver_path = "\\System32\\Mlwx486.sys" ascii nocase
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        $driver_path and pe.imports("kernel32.dll", "FindResourceA") and
        pe.imports("kernel32.dll", "LoadResource") and
        pe.imports("advapi32.dll", "CreateServiceA")
}

rule PMA_Lab10_03_ProcHelper_Loader_Indicators : course chapter10 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $driver_path = "\\System32\\Lab10-03.sys" ascii nocase
        $training_page = "http://www.malwareanalysisbook.com/ad.html" wide
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        all of them and pe.imports("kernel32.dll", "DeviceIoControl") and
        pe.imports("advapi32.dll", "CreateServiceA")
}

rule PMA_Lab10_03_ProcHelper_Driver_Indicators : course chapter10 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $device = "\\Device\\ProcHelper" wide
        $link = "\\DosDevices\\ProcHelper" wide
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and
        all of them and pe.imports("ntoskrnl.exe", "IoCreateDevice") and
        pe.imports("ntoskrnl.exe", "IoCreateSymbolicLink")
}
