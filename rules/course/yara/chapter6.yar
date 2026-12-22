import "pe"

private rule PMA_Chapter6_X86_Exercise
{
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and
        pe.number_of_sections == 3 and
        pe.imports("wininet.dll", "InternetGetConnectedState")
}

rule PMA_Lab06_01_Connectivity_Exercise : course chapter6 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "low"
    condition:
        PMA_Chapter6_X86_Exercise and filesize == 40KB and
        uint32(0x3c) == 0xe8 and pe.imports("wininet.dll") == 1 and
        pe.sections[0].name == ".text" and pe.sections[1].name == ".rdata" and
        pe.sections[2].name == ".data"
}

rule PMA_Lab06_02_Training_Page_Indicators : course chapter6 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $training_page = "http://www.practicalmalwareanalysis.com/cc.htm" ascii fullword
    condition:
        PMA_Chapter6_X86_Exercise and $training_page and
        pe.imports("wininet.dll", "InternetOpenUrlA") and
        pe.imports("wininet.dll", "InternetReadFile") and
        not pe.imports("advapi32.dll", "RegSetValueExA")
}

private rule PMA_Chapter6_Training_RunKey_Indicators
{
    strings:
        $training_page = "http://www.practicalmalwareanalysis.com/cc.htm" ascii fullword
        $run_key = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii fullword
        $file_path = "C:\\Temp\\cc.exe" ascii fullword
    condition:
        PMA_Chapter6_X86_Exercise and all of them and
        pe.imports("wininet.dll", "InternetOpenUrlA") and
        pe.imports("advapi32.dll", "RegSetValueExA") and
        pe.imports("kernel32.dll", "CopyFileA")
}

// The two audited builds share the string and import indicators. Their PE header offsets differ.
rule PMA_Lab06_03_Training_RunKey_Indicators : course chapter6 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    condition:
        PMA_Chapter6_Training_RunKey_Indicators and uint32(0x3c) == 0xd8
}

rule PMA_Lab06_04_Training_RunKey_Indicators : course chapter6 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    condition:
        PMA_Chapter6_Training_RunKey_Indicators and uint32(0x3c) == 0xe0
}
