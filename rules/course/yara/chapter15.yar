import "pe"

rule PMA_Lab15_01_Training_Build_Indicators : course chapter15 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    strings:
        $indicator_1 = "Good Job!" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("msvcrt.dll", "printf") and pe.number_of_sections > 0 and
        pe.sections[0].name == ".text" and pe.sections[0].virtual_size == 444 and filesize == 16384
}

rule PMA_Lab15_02_Internet_Strings_Indicators : course chapter15 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    strings:
        $indicator_1 = "not enough name" ascii
        $indicator_2 = "internet unable" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("shell32.dll", "ShellExecuteA") and pe.imports("wininet.dll", "InternetReadFile")
}

rule PMA_Lab15_03_Process_Viewer_Indicators : course chapter15 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "TalonTech Consulting LLC." ascii
        $indicator_2 = "Process Viewer v1.3" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("urlmon.dll", "URLDownloadToFileA") and
        pe.imports("kernel32.dll", "CreateToolhelp32Snapshot")
}
