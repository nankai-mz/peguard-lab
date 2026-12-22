/*
    PEGuard Detection Rules - Hacktools & Credential Dumping
    Confidence: High
*/

rule Mimikatz_Credentials_Dump {
    meta:
        description = "Detects Mimikatz credential extraction strings and function commands"
        author = "PEGuard Antivirus Research"
        confidence = "high"
        severity = "critical"
        family = "Mimikatz"
        evidence_type = "capability"
    strings:
        $m1 = "sekurlsa::logonpasswords" ascii nocase
        $m2 = "lsadump::sam" ascii nocase
        $m3 = "privilege::debug" ascii nocase
        $m4 = "token::elevate" ascii nocase
        $m5 = "gentilkiwi.com" ascii nocase
    condition:
        uint16(0) == 0x5A4D and (any of ($m1, $m2) or 2 of ($m3, $m4, $m5))
}

rule Suspicious_Process_Injection {
    meta:
        description = "Detects characteristic API imports for process hollowing and DLL injection"
        author = "PEGuard Antivirus Research"
        confidence = "medium"
        severity = "high"
        category = "injection"
        evidence_type = "capability"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "QueueUserAPC" ascii
        $a5 = "NtUnmapViewOfSection" ascii
    condition:
        uint16(0) == 0x5A4D and (all of ($a1, $a2, $a3) or ($a1 and $a2 and $a4) or ($a5 and $a1 and $a2))
}
