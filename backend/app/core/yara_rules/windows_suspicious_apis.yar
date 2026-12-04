rule Windows_Process_Injection_APIs
{
    meta:
        description = "Detects combinations of process injection API imports"
        category = "process_injection"
        severity = "high"
        confidence = "medium"

    strings:
        $api1 = "VirtualAllocEx" ascii wide
        $api2 = "WriteProcessMemory" ascii wide
        $api3 = "CreateRemoteThread" ascii wide
        $api4 = "NtCreateThreadEx" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        2 of ($api*)
}
