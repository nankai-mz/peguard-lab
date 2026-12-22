import "pe"

rule PMA_Lab21_01_AMD64_Layout_Indicators : course chapter21 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_AMD64 and not pe.is_dll() and
        pe.imports("kernel32.dll", "CreateProcessA") and pe.imports("ws2_32.dll", 115) and
        pe.imports("ws2_32.dll", 4) and pe.sections[0].name == ".text" and
        pe.sections[0].virtual_size == 20920 and pe.number_of_sections > 3 and
        pe.sections[3].name == ".pdata" and pe.sections[3].virtual_size == 1344
}

rule PMA_Lab21_02_Companion_Resources_Indicators : course chapter21 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "Lab21-02x.dll" ascii
        $indicator_2 = "Lab21-02x.exe" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("kernel32.dll", "FindResourceA") and pe.imports("kernel32.dll", "LoadResource") and
        pe.number_of_sections > 3 and pe.sections[3].name == ".rsrc" and
        pe.sections[3].virtual_size == 141954
}
