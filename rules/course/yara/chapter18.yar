import "pe"

rule PMA_Lab18_01_UPX_Layout_Indicators : course chapter18 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    strings:
        $indicator_1 = "ys1.com/%s" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("urlmon.dll", "URLDownloadToCacheFileA") and pe.sections[0].name == ".text" and
        pe.sections[0].raw_data_size == 0 and pe.number_of_sections > 2 and
        pe.sections[2].name == "UPX2"
}

rule PMA_Lab18_03_PEC_Layout_Indicators : course chapter18 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        pe.imports("kernel32.dll", "GetModuleHandleA") and pe.imports("ws2_32.dll", 115) and
        pe.sections[0].name == "pec1" and pe.sections[0].virtual_size == 16384 and
        pe.number_of_sections > 1 and pe.sections[1].name == "pec2" and
        pe.sections[1].raw_data_size == 2048
}

rule PMA_Lab18_04_ASPack_Layout_Indicators : course chapter18 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        pe.imports("advapi32.dll", "OpenSCManagerA") and pe.imports("shell32.dll", "ShellExecuteA") and
        pe.sections[3].name == ".aspack" and pe.sections[3].virtual_size == 8192 and
        pe.number_of_sections > 4 and pe.sections[4].name == ".adata" and
        pe.sections[4].raw_data_size == 0
}
