// Functional demo only. This is not a malware-detection signature.
rule PEGuard_Demo_Marker
{
    meta:
        confidence = "low"
        purpose = "functional-test-only"
    strings:
        $marker = "PEGuard Demo Marker"
    condition:
        uint16(0) == 0x5A4D and $marker
}
