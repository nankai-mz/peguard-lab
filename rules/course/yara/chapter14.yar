import "pe"

rule PMA_Lab14_01_Image_URL_Indicators : course chapter14 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "http://www.practicalmalwareanalysis.com/%s/%c.png" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("urlmon.dll", "URLDownloadToCacheFileA") and
        pe.imports("advapi32.dll", "GetCurrentHwProfileA")
}

rule PMA_Lab14_02_Local_Training_Page_Indicators : course chapter14 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "http://127.0.0.1/tenfour.html" wide
        $indicator_2 = "Internet Surf" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("wininet.dll", "InternetOpenUrlA") and
        pe.imports("shell32.dll", "ShellExecuteExA")
}

rule PMA_Lab14_03_Start_Page_Indicators : course chapter14 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "http://www.practicalmalwareanalysis.com/start.htm" ascii
        $indicator_2 = "C:\\autobat.exe" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("urlmon.dll", "URLDownloadToCacheFileA") and
        pe.imports("wininet.dll", "InternetOpenUrlA")
}
