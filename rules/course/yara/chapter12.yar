import "pe"

rule PMA_Lab12_01_Companion_DLL_Indicators : course chapter12 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and pe.is_dll() and
        pe.imports("kernel32.dll", "CreateThread") and pe.imports("user32.dll", "MessageBoxA") and
        pe.sections[0].name == ".text" and pe.sections[0].virtual_size == 21766 and
        pe.number_of_sections > 3 and pe.sections[3].name == ".reloc"
}

rule PMA_Lab12_01_Companion_EXE_Indicators : course chapter12 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "Lab12-01.dll" ascii
        $indicator_2 = "explorer.exe" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("kernel32.dll", "CreateRemoteThread") and
        pe.imports("kernel32.dll", "WriteProcessMemory")
}

rule PMA_Lab12_03_Window_Hook_Layout_Indicators : course chapter12 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
        evidence_type = "course_feature"
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        pe.imports("user32.dll", "SetWindowsHookExA") and
        pe.imports("user32.dll", "UnhookWindowsHookEx") and
        pe.imports("user32.dll", "GetForegroundWindow") and pe.number_of_sections > 0 and
        pe.sections[0].name == ".text" and pe.sections[0].virtual_size == 11574
}

rule PMA_Lab12_04_Update_Resource_Indicators : course chapter12 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "http://www.practicalmalwareanalysis.com/updater.exe" ascii
        $indicator_2 = "\\system32\\wupdmgrd.exe" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("kernel32.dll", "FindResourceA") and pe.imports("kernel32.dll", "LoadResource")
}
