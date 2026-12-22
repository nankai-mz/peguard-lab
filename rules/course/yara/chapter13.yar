import "pe"

rule PMA_Lab13_01_Resource_Internet_Layout_Indicators : course chapter13 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    strings:
        $indicator_1 = "http://%s/%s/" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("kernel32.dll", "LoadResource") and pe.imports("wininet.dll", "InternetOpenUrlA") and
        pe.imports("wininet.dll", "InternetReadFile") and pe.number_of_sections > 3 and
        pe.sections[3].name == ".rsrc" and pe.sections[3].virtual_size == 128
}

rule PMA_Lab13_02_Bitmap_Layout_Indicators : course chapter13 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        pe.imports("gdi32.dll", "BitBlt") and pe.imports("gdi32.dll", "GetDIBits") and
        pe.imports("user32.dll", "GetDesktopWindow") and pe.sections[0].name == ".text" and
        pe.sections[0].virtual_size == 17380 and pe.number_of_sections > 2 and
        pe.sections[2].name == ".data" and pe.sections[2].virtual_size == 7708
}

rule PMA_Lab13_03_Network_Layout_Indicators : course chapter13 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    strings:
        $indicator_1 = "www.practicalmalwareanalysis.com" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("kernel32.dll", "CreateProcessA") and pe.imports("ws2_32.dll", 4) and
        pe.number_of_sections > 0 and pe.sections[0].name == ".text" and
        pe.sections[0].virtual_size == 44638
}
