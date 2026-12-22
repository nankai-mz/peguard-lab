/*
    PEGuard Detection Rules - Packers and Protectors
    Confidence: Medium / Low
*/

rule UPX_Compressed_PE {
    meta:
        description = "Detects UPX compressed executable sections"
        author = "PEGuard Antivirus Research"
        confidence = "medium"
        severity = "low"
        category = "packer"
        evidence_type = "capability"
    strings:
        $u1 = "UPX0" ascii
        $u2 = "UPX1" ascii
        $u3 = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and (all of ($u1, $u2) or $u3)
}

rule Suspicious_Anti_Debug {
    meta:
        description = "Detects multiple anti-debugging APIs embedded in PE binary"
        author = "PEGuard Antivirus Research"
        confidence = "medium"
        severity = "medium"
        category = "evasion"
        evidence_type = "capability"
    strings:
        $d1 = "IsDebuggerPresent" ascii
        $d2 = "CheckRemoteDebuggerPresent" ascii
        $d3 = "NtQueryInformationProcess" ascii
        $d4 = "OutputDebugStringA" ascii
    condition:
        uint16(0) == 0x5A4D and 3 of ($d1, $d2, $d3, $d4)
}
