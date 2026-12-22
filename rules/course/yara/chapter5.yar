import "pe"

rule PMA_Lab05_01_Xdoors_Indicators : course chapter5 experimental
{
    meta:
        source = "PEGuard guest static evidence 2026-11-30"
        confidence = "medium"
    strings:
        $rdo_marker = "[This is RDO]" ascii
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and pe.is_dll() and
        $rdo_marker and
        for any section in pe.sections : (section.name == "xdoors_d") and
        pe.exports("InstallRT") and pe.exports("StartEXS")
}
