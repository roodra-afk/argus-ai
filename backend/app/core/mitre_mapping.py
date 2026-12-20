MITRE_MAPPING = {
    "T1055": {
        "name": "Process Injection",
        "tactics": ["Defense Evasion", "Privilege Escalation"],
        "reference": "https://attack.mitre.org/techniques/T1055/",
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactics": ["Execution"],
        "reference": "https://attack.mitre.org/techniques/T1059/",
    },
    "T1547.001": {
        "name": "Registry Run Keys / Startup Folder",
        "tactics": ["Persistence", "Privilege Escalation"],
        "reference": "https://attack.mitre.org/techniques/T1547/001/",
    },
    "T1053.005": {
        "name": "Scheduled Task",
        "tactics": ["Execution", "Persistence", "Privilege Escalation"],
        "reference": "https://attack.mitre.org/techniques/T1053/005/",
    },
    "T1543.003": {
        "name": "Windows Service",
        "tactics": ["Persistence", "Privilege Escalation"],
        "reference": "https://attack.mitre.org/techniques/T1543/003/",
    },
    "T1003.001": {
        "name": "LSASS Memory",
        "tactics": ["Credential Access"],
        "reference": "https://attack.mitre.org/techniques/T1003/001/",
    },
}
