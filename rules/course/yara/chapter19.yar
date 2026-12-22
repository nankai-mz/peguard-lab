import "pe"

rule PMA_Lab19_02_Import_Layout_Indicators : course chapter19 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        pe.imports("kernel32.dll", "VirtualAllocEx") and
        pe.imports("kernel32.dll", "WriteProcessMemory") and
        pe.imports("kernel32.dll", "CreateRemoteThread") and pe.sections[0].name == ".text" and
        pe.sections[0].virtual_size == 19768 and pe.number_of_sections > 2 and
        pe.sections[2].name == ".data" and pe.sections[2].virtual_size == 16840
}

rule PMA_Lab19_Training_Launcher_Indicators : course chapter19 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    strings:
        $indicator_1 = "Usage: shellcode_launcher.exe" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("kernel32.dll", "ReadFile") and pe.imports("kernel32.dll", "VirtualAlloc") and
        pe.number_of_sections > 0 and pe.sections[0].name == ".text" and
        pe.sections[0].virtual_size == 22872
}
