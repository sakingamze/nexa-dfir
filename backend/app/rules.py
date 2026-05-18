DETECTION_RULES = [
    {
        "name": "PowerShell Script Execution",
        "field": "extension",
        "contains": "ps1",
        "severity": "high",
        "score": 50,
        "mitre": "T1059 - Command Execution",
        "ioc": "PowerShell script artifact detected",
    },
    {
        "name": "Executable in Temp Folder",
        "field": "path",
        "contains": "temp",
        "severity": "high",
        "score": 45,
        "mitre": "T1070 - Defense Evasion",
        "ioc": "Executable or script located in temporary directory",
    },
    {
        "name": "Suspicious Invoice Executable",
        "field": "filename",
        "contains": "invoice",
        "severity": "medium",
        "score": 35,
        "mitre": "T1204 - User Execution",
        "ioc": "Social engineering filename pattern",
    },
    {
        "name": "Batch Script Artifact",
        "field": "extension",
        "contains": "bat",
        "severity": "high",
        "score": 45,
        "mitre": "T1059 - Command Execution",
        "ioc": "Batch script artifact detected",
    },
]


def apply_detection_rules(file_data: dict):
    matched_rules = []
    extra_score = 0
    mitre_hits = []
    ioc_hits = []

    for rule in DETECTION_RULES:
        field_value = str(file_data.get(rule["field"], "")).lower()
        keyword = rule["contains"].lower()

        if keyword in field_value:
            matched_rules.append(rule["name"])
            extra_score += rule["score"]
            mitre_hits.append(rule["mitre"])
            ioc_hits.append(rule["ioc"])

    return {
        "matched_rules": matched_rules,
        "rule_score": extra_score,
        "mitre_hits": list(set(mitre_hits)),
        "ioc_hits": list(set(ioc_hits)),
    }