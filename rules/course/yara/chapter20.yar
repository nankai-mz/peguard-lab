import "pe"

rule PMA_Lab20_01_Download_Name_Indicators : course chapter20 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "http://www.practicalmalwareanalysis.com/cpp.html" ascii
        $indicator_2 = "empdownload.exe" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("urlmon.dll", "URLDownloadToFileA")
}

rule PMA_Lab20_02_FTP_Host_Indicators : course chapter20 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "ftp.practicalmalwarenalaysis.com" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("wininet.dll", "FtpPutFileA") and pe.imports("wininet.dll", "InternetConnectA")
}

rule PMA_Lab20_03_Web_Command_Markers_Indicators : course chapter20 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $indicator_1 = "/srv.html" ascii
        $indicator_2 = "/put.html" ascii
        $indicator_3 = "/response.html" ascii
        $indicator_4 = "config.dat" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them and
        pe.imports("kernel32.dll", "GetComputerNameA") and pe.imports("ws2_32.dll", 19)
}
