import "pe"

rule PMA_Lab03_01_WinVMX_Indicators : course chapter3 experimental
{
    meta:
        source = "Lab 4 archived Lab03-01 static string inventory"
        confidence = "medium"
    strings:
        $service = "VideoDriver" ascii fullword
        $marker = "WinVMX32-" ascii
        $filename = "vmx32to64.exe" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them
}

rule PMA_Lab03_02_IPRIP_DLL_Indicators : course chapter3 experimental
{
    meta:
        source = "Lab 4 archived Lab03-02 static string inventory"
        confidence = "medium"
    strings:
        $service_main = "ServiceMain" ascii fullword
        $install_name = "installA" ascii fullword
        $marker = "IPRIP" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and pe.is_dll() and all of them
}

rule PMA_Lab03_03_Localization_Indicators : course chapter3 experimental
{
    meta:
        source = "Lab 4 archived Lab03-03 static string inventory"
        confidence = "medium"
    strings:
        $resource = "LOCALIZATION" ascii wide fullword
        $image = "\\svchost.exe" ascii fullword
        $api_name = "SetThreadContext" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them
}

rule PMA_Lab03_04_XPS_Indicators : course chapter3 experimental
{
    meta:
        source = "Lab 4 archived Lab03-04 static string inventory"
        confidence = "medium"
    strings:
        $registry_path = "SOFTWARE\\Microsoft \\XPS" ascii
        $keyword = "DOWNLOAD" ascii fullword
        $training_domain = "www.practicalmalwareanalysis.com" ascii fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and not pe.is_dll() and all of them
}
