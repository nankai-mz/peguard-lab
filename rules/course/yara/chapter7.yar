import "pe"

rule PMA_Lab07_01_MalService_Indicators : course chapter7 experimental
{
    meta:
        source = "Lab 6 archived Lab07-01 static string inventory"
        confidence = "medium"
    strings:
        $service = "MalService" ascii fullword
        $service_api = "StartServiceCtrlDispatcherA" ascii fullword
        $training_domain = "www.malwareanalysisbook.com" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them
}

rule PMA_Lab07_02_BrowserPage_Indicators : course chapter7 experimental
{
    meta:
        source = "Lab 6 archived Lab07-02 static string inventory"
        confidence = "medium"
    strings:
        $page = "www.malwareanalysisbook.com/ad.html" wide
        $com_api = "CoCreateInstance" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them
}

rule PMA_Lab07_03_Companion_Indicators : course chapter7 experimental
{
    meta:
        source = "Lab 6 archived Lab07-03 EXE static string inventory"
        confidence = "medium"
    strings:
        $system_alias = "\\system32\\kerne132.dll" ascii nocase
        $companion = "Lab07-03.dll" ascii fullword
        $enumeration_api = "FindFirstFileA" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them
}
