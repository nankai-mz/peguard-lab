import "pe"

rule Lab5_HRTG_BeiGuo_Indicators : course lab5 experimental
{
    meta:
        description = "Static string combination recorded for the archived hrtg sample"
        source = "Lab 5 static evidence and extracted strings"
        confidence = "medium"
        evidence_type = "indicator"
    strings:
        $run_path = "software\\microsoft\\windows\\CurrentVersion\\Run\\BeiGuo" ascii nocase
        $shell_name = "explorer.exe" ascii nocase fullword
        $query_marker = "search?q=virus.exe" ascii nocase
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and all of them
}

rule Lab5_BUG32_Path_Indicators : course lab5 experimental
{
    meta:
        description = "Co-occurring sample-specific BUG32 filenames and directory"
        source = "Lab 5 static evidence and extracted strings"
        confidence = "medium"
        evidence_type = "indicator"
    strings:
        $script_one = "C:\\bug32\\jaq.vbs" ascii nocase
        $script_two = "C:\\bug32\\runner.vbs" ascii nocase
        $installer = "C:\\bug32\\fst.msi" ascii nocase
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and all of them
}

rule Lab5_YHZLL_Syste2_Indicators : course lab5 experimental
{
    meta:
        description = "Static Syste2 registry path and related process-name strings"
        source = "Lab 5 static evidence and extracted strings"
        confidence = "medium"
        evidence_type = "indicator"
    strings:
        $run_path = "software\\microsoft\\windows\\CurrentVersion\\Run\\Syste2.exe" ascii nocase
        $shell_name = "explorer.exe" ascii nocase fullword
        $task_manager = "taskmgr.exe" ascii nocase fullword
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and all of them
}

rule Lab5_BossDaMajor_Path_Indicators : course lab5 experimental
{
    meta:
        description = "Co-occurring sample-specific Mrsmajor component paths"
        source = "Lab 5 static evidence and extracted strings"
        confidence = "medium"
        evidence_type = "indicator"
    strings:
        $launcher = "\\mrsmajor\\Launcher.vbs" ascii nocase
        $secondary_launcher = "\\mrsmajor\\mrsmajorlauncher.vbs" ascii nocase
        $gui = "\\mrsmajor\\mrsmjrgui.exe" ascii nocase
    condition:
        pe.is_pe and pe.machine == pe.MACHINE_I386 and all of them
}
