/*
    PEGuard Detection Rules - Ransomware Signatures
    Source: Local experimental heuristic; no cited provenance or real-data validation yet
    Confidence: High
*/

rule Ransomware_Common_Strings {
    meta:
        description = "Detects common ransomware ransom note and shadow copy destruction strings"
        author = "PEGuard Antivirus Research"
        confidence = "high"
        severity = "critical"
        category = "ransomware"
        evidence_type = "indicator"
    strings:
        $s1 = "vssadmin.exe Delete Shadows" nocase
        $s2 = "wbadmin delete catalog" nocase
        $s3 = "bcdedit /set {default} bootstatuspolicy ignoreallfailures" nocase
        $s4 = "Your files are encrypted" nocase
        $s5 = "All your important files have been encrypted" nocase
        $s6 = "Send bitcoins to" nocase
        $s7 = ".onion" nocase
        $s8 = "Decryption key" nocase
    condition:
        uint16(0) == 0x5A4D and (any of ($s1, $s2, $s3) or 2 of ($s4, $s5, $s6, $s7, $s8))
}

rule WannaCry_Indicators {
    meta:
        description = "Detects WannaCry ransomware dropper and payload markers"
        author = "PEGuard Antivirus Research"
        confidence = "high"
        severity = "critical"
        family = "WannaCry"
        evidence_type = "indicator"
    strings:
        $url1 = "http://www.iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com" ascii
        $url2 = "http://www.ifferfsodp9ifjaposdfjhgosurijfaewrwergwea.com" ascii
        $msg1 = "WNcry@2ol7" ascii
        $msg2 = "taskse.exe" ascii nocase
        $msg3 = "taskhsvc.exe" ascii nocase
    condition:
        uint16(0) == 0x5A4D and ($url1 or $url2 or ($msg1 and 1 of ($msg2, $msg3)))
}
