"""Local MITRE ATT&CK technique catalog (~30 techniques, no network needed)."""

TECHNIQUES: dict[str, dict] = {
    # --- Initial Access ---
    "T1566": {
        "id": "T1566", "name": "Phishing", "tactic": "initial-access",
        "url": "https://attack.mitre.org/techniques/T1566/",
        "description": "Adversary sends phishing messages to gain access.",
        "kill_chain_phase": "delivery",
    },
    "T1566.001": {
        "id": "T1566.001", "name": "Spearphishing Attachment", "tactic": "initial-access",
        "url": "https://attack.mitre.org/techniques/T1566/001/",
        "description": "Spearphishing with a malicious attachment.",
        "kill_chain_phase": "delivery",
    },
    "T1078": {
        "id": "T1078", "name": "Valid Accounts", "tactic": "defense-evasion",
        "url": "https://attack.mitre.org/techniques/T1078/",
        "description": "Adversary uses legitimate credentials.",
        "kill_chain_phase": "exploitation",
    },
    # --- Execution ---
    "T1204": {
        "id": "T1204", "name": "User Execution", "tactic": "execution",
        "url": "https://attack.mitre.org/techniques/T1204/",
        "description": "User executes malicious content.",
        "kill_chain_phase": "exploitation",
    },
    "T1204.002": {
        "id": "T1204.002", "name": "Malicious File", "tactic": "execution",
        "url": "https://attack.mitre.org/techniques/T1204/002/",
        "description": "User opens a malicious file leading to code execution.",
        "kill_chain_phase": "exploitation",
    },
    "T1059": {
        "id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "execution",
        "url": "https://attack.mitre.org/techniques/T1059/",
        "description": "Adversary abuses command and script interpreters.",
        "kill_chain_phase": "exploitation",
    },
    "T1059.001": {
        "id": "T1059.001", "name": "PowerShell", "tactic": "execution",
        "url": "https://attack.mitre.org/techniques/T1059/001/",
        "description": "Adversary uses PowerShell for execution.",
        "kill_chain_phase": "exploitation",
    },
    # --- Credential Access ---
    "T1110": {
        "id": "T1110", "name": "Brute Force", "tactic": "credential-access",
        "url": "https://attack.mitre.org/techniques/T1110/",
        "description": "Adversary uses brute force to crack credentials.",
        "kill_chain_phase": "exploitation",
    },
    "T1110.001": {
        "id": "T1110.001", "name": "Password Guessing", "tactic": "credential-access",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
        "description": "Adversary attempts to guess passwords.",
        "kill_chain_phase": "exploitation",
    },
    "T1003": {
        "id": "T1003", "name": "OS Credential Dumping", "tactic": "credential-access",
        "url": "https://attack.mitre.org/techniques/T1003/",
        "description": "Adversary dumps credentials from the OS.",
        "kill_chain_phase": "exploitation",
    },
    "T1003.001": {
        "id": "T1003.001", "name": "LSASS Memory", "tactic": "credential-access",
        "url": "https://attack.mitre.org/techniques/T1003/001/",
        "description": "Adversary accesses LSASS memory for credential material.",
        "kill_chain_phase": "exploitation",
    },
    "T1555": {
        "id": "T1555", "name": "Credentials from Password Stores", "tactic": "credential-access",
        "url": "https://attack.mitre.org/techniques/T1555/",
        "description": "Adversary searches password stores for credentials.",
        "kill_chain_phase": "exploitation",
    },
    # --- Discovery ---
    "T1082": {
        "id": "T1082", "name": "System Information Discovery", "tactic": "discovery",
        "url": "https://attack.mitre.org/techniques/T1082/",
        "description": "Adversary gathers system information.",
        "kill_chain_phase": "reconnaissance",
    },
    "T1083": {
        "id": "T1083", "name": "File and Directory Discovery", "tactic": "discovery",
        "url": "https://attack.mitre.org/techniques/T1083/",
        "description": "Adversary enumerates files and directories.",
        "kill_chain_phase": "reconnaissance",
    },
    "T1087": {
        "id": "T1087", "name": "Account Discovery", "tactic": "discovery",
        "url": "https://attack.mitre.org/techniques/T1087/",
        "description": "Adversary enumerates accounts on a system.",
        "kill_chain_phase": "reconnaissance",
    },
    "T1018": {
        "id": "T1018", "name": "Remote System Discovery", "tactic": "discovery",
        "url": "https://attack.mitre.org/techniques/T1018/",
        "description": "Adversary discovers remote systems on the network.",
        "kill_chain_phase": "reconnaissance",
    },
    # --- Lateral Movement ---
    "T1021": {
        "id": "T1021", "name": "Remote Services", "tactic": "lateral-movement",
        "url": "https://attack.mitre.org/techniques/T1021/",
        "description": "Adversary uses remote services to move laterally.",
        "kill_chain_phase": "lateral-movement",
    },
    "T1021.001": {
        "id": "T1021.001", "name": "Remote Desktop Protocol", "tactic": "lateral-movement",
        "url": "https://attack.mitre.org/techniques/T1021/001/",
        "description": "Adversary uses RDP for lateral movement.",
        "kill_chain_phase": "lateral-movement",
    },
    "T1021.002": {
        "id": "T1021.002", "name": "SMB/Windows Admin Shares", "tactic": "lateral-movement",
        "url": "https://attack.mitre.org/techniques/T1021/002/",
        "description": "Adversary uses SMB or admin shares for lateral movement.",
        "kill_chain_phase": "lateral-movement",
    },
    "T1570": {
        "id": "T1570", "name": "Lateral Tool Transfer", "tactic": "lateral-movement",
        "url": "https://attack.mitre.org/techniques/T1570/",
        "description": "Adversary transfers tools between internal systems.",
        "kill_chain_phase": "lateral-movement",
    },
    # --- Defense Evasion ---
    "T1055": {
        "id": "T1055", "name": "Process Injection", "tactic": "defense-evasion",
        "url": "https://attack.mitre.org/techniques/T1055/",
        "description": "Adversary injects code into processes.",
        "kill_chain_phase": "installation",
    },
    "T1070": {
        "id": "T1070", "name": "Indicator Removal", "tactic": "defense-evasion",
        "url": "https://attack.mitre.org/techniques/T1070/",
        "description": "Adversary deletes or modifies indicators of compromise.",
        "kill_chain_phase": "actions-on-objectives",
    },
    "T1070.004": {
        "id": "T1070.004", "name": "File Deletion", "tactic": "defense-evasion",
        "url": "https://attack.mitre.org/techniques/T1070/004/",
        "description": "Adversary deletes files to remove evidence.",
        "kill_chain_phase": "actions-on-objectives",
    },
    # --- Command and Control ---
    "T1071": {
        "id": "T1071", "name": "Application Layer Protocol", "tactic": "command-and-control",
        "url": "https://attack.mitre.org/techniques/T1071/",
        "description": "Adversary communicates using application layer protocols.",
        "kill_chain_phase": "command-and-control",
    },
    "T1071.001": {
        "id": "T1071.001", "name": "Web Protocols", "tactic": "command-and-control",
        "url": "https://attack.mitre.org/techniques/T1071/001/",
        "description": "Adversary uses HTTP/HTTPS for C2.",
        "kill_chain_phase": "command-and-control",
    },
    "T1105": {
        "id": "T1105", "name": "Ingress Tool Transfer", "tactic": "command-and-control",
        "url": "https://attack.mitre.org/techniques/T1105/",
        "description": "Adversary transfers tools from external systems.",
        "kill_chain_phase": "command-and-control",
    },
    # --- Exfiltration ---
    "T1041": {
        "id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "exfiltration",
        "url": "https://attack.mitre.org/techniques/T1041/",
        "description": "Adversary exfiltrates data over the C2 channel.",
        "kill_chain_phase": "exfiltration",
    },
    "T1048": {
        "id": "T1048", "name": "Exfiltration Over Alternative Protocol", "tactic": "exfiltration",
        "url": "https://attack.mitre.org/techniques/T1048/",
        "description": "Adversary exfiltrates data via non-C2 protocol.",
        "kill_chain_phase": "exfiltration",
    },
    # --- Impact ---
    "T1486": {
        "id": "T1486", "name": "Data Encrypted for Impact", "tactic": "impact",
        "url": "https://attack.mitre.org/techniques/T1486/",
        "description": "Adversary encrypts data to deny availability (ransomware).",
        "kill_chain_phase": "actions-on-objectives",
    },
    "T1489": {
        "id": "T1489", "name": "Service Stop", "tactic": "impact",
        "url": "https://attack.mitre.org/techniques/T1489/",
        "description": "Adversary stops services to deny availability.",
        "kill_chain_phase": "actions-on-objectives",
    },
    # --- Persistence ---
    "T1053": {
        "id": "T1053", "name": "Scheduled Task/Job", "tactic": "persistence",
        "url": "https://attack.mitre.org/techniques/T1053/",
        "description": "Adversary creates a scheduled task for persistence.",
        "kill_chain_phase": "installation",
    },
    "T1569": {
        "id": "T1569", "name": "System Services", "tactic": "execution",
        "url": "https://attack.mitre.org/techniques/T1569/",
        "description": "Adversary uses system services for execution.",
        "kill_chain_phase": "exploitation",
    },
}


KILL_CHAIN_PHASES = [
    "reconnaissance",
    "delivery",
    "exploitation",
    "installation",
    "command-and-control",
    "lateral-movement",
    "actions-on-objectives",
    "exfiltration",
]


def get_technique(technique_id: str) -> dict | None:
    return TECHNIQUES.get(technique_id)


def get_techniques_by_tactic(tactic: str) -> list[dict]:
    return [t for t in TECHNIQUES.values() if t["tactic"] == tactic]


def get_all_techniques() -> list[dict]:
    return list(TECHNIQUES.values())


def get_phase_order(phase: str) -> int:
    try:
        return KILL_CHAIN_PHASES.index(phase)
    except ValueError:
        return 99
