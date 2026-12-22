import "pe"

rule PMA_Lab16_01_XPS_Service_Indicators : course chapter16 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "SOFTWARE\\Microsoft \\XPS" ascii
        $indicator_2 = "http://www.practicalmalwareanalysis.com" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("advapi32.dll", "ChangeServiceConfigA") and
        pe.imports("advapi32.dll", "RegSetValueExA")
}

rule PMA_Lab16_02_TLS_Layout_Indicators : course chapter16 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        pe.imports("kernel32.dll", "OutputDebugStringA") and pe.imports("user32.dll", "FindWindowA") and
        pe.sections[0].name == ".tls" and pe.sections[0].virtual_size == 621 and
        pe.number_of_sections > 1 and pe.sections[1].name == ".text" and
        pe.sections[1].virtual_size == 18680
}

rule PMA_Lab16_03_Timing_Layout_Indicators : course chapter16 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        pe.imports("kernel32.dll", "QueryPerformanceCounter") and
        pe.imports("kernel32.dll", "GetTickCount") and pe.imports("shell32.dll", "ShellExecuteA") and
        pe.sections[0].name == ".text" and pe.sections[0].virtual_size == 15310 and
        pe.number_of_sections > 2 and pe.sections[2].name == ".data" and
        pe.sections[2].virtual_size == 10780
}
