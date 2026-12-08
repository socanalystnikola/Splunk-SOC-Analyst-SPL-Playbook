# MITRE ATT&CK — 39 SPL search lessons

[Home](../README.md)

![Technique lesson telemetry coverage by provider](../assets/technique-telemetry-map.svg)

All 39 technique IDs from the study inventory, organized as SPL lessons rather than case reports. These are starting searches, not guaranteed production detections. Each lesson links to its applicable event IDs and explains the conclusion limits.

| ID | Technique | Candidate telemetry |
|---|---|---|
| [T1204.002](T1204.002/README.md) | User Execution: Malicious File | Sysmon 1, Sysmon 11 |
| [T1059.001](T1059.001/README.md) | Command and Scripting Interpreter: PowerShell | Sysmon 1, PowerShell 4104 |
| [T1105](T1105/README.md) | Ingress Tool Transfer | Sysmon 1, Sysmon 3, Sysmon 11, PowerShell 4104 |
| [T1033](T1033/README.md) | System Owner/User Discovery | Sysmon 1, PowerShell 4104 |
| [T1082](T1082/README.md) | System Information Discovery | Sysmon 1, PowerShell 4104 |
| [T1016](T1016/README.md) | System Network Configuration Discovery | Sysmon 1, PowerShell 4104 |
| [T1087.001](T1087.001/README.md) | Account Discovery: Local Account | Sysmon 1, PowerShell 4104 |
| [T1057](T1057/README.md) | Process Discovery | Sysmon 1, PowerShell 4104 |
| [T1547.001](T1547.001/README.md) | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | Sysmon 11, Sysmon 12, Sysmon 13, Sysmon 14 |
| [T1053.005](T1053.005/README.md) | Scheduled Task/Job: Scheduled Task | Security 4698, Security 4702, Sysmon 1 |
| [T1218.011](T1218.011/README.md) | System Binary Proxy Execution: Rundll32 | Sysmon 1, Sysmon 7 |
| [T1047](T1047/README.md) | Windows Management Instrumentation | Sysmon 1, PowerShell 4104 |
| [T1124](T1124/README.md) | System Time Discovery | Sysmon 1, PowerShell 4104 |
| [T1069.001](T1069.001/README.md) | Permission Groups Discovery: Local Groups | Sysmon 1, PowerShell 4104 |
| [T1560.001](T1560.001/README.md) | Archive Collected Data: Archive via Utility | Sysmon 1, Sysmon 11, PowerShell 4104 |
| [T1005](T1005/README.md) | Data from Local System | PowerShell 4104, Security 4663 |
| [T1113](T1113/README.md) | Screen Capture | Sysmon 1, Sysmon 11 |
| [T1018](T1018/README.md) | Remote System Discovery | Sysmon 1, Sysmon 3, Sysmon 22 |
| [T1046](T1046/README.md) | Network Service Discovery | Sysmon 1, Sysmon 3, PowerShell 4104 |
| [T1003.001](T1003.001/README.md) | OS Credential Dumping: LSASS Memory | Sysmon 10 |
| [T1070.001](T1070.001/README.md) | Indicator Removal: Clear Windows Event Logs | Security 1102, System 104 |
| [T1562.001](T1562.001/README.md) | Impair Defenses: Disable or Modify Tools (study mapping) | Defender 5001, Defender 5007, Sysmon 1 |
| [T1136.001](T1136.001/README.md) | Create Account: Local Account | Security 4720, Security 4726 |
| [T1098](T1098/README.md) | Account Manipulation | Security 4722, Security 4724, Security 4725, Security 4732, Security 4733, Security 4738, Security 4781 |
| [T1543.003](T1543.003/README.md) | Create or Modify System Process: Windows Service | System 7045, Security 4697, Sysmon 1 |
| [T1021.001](T1021.001/README.md) | Remote Services: Remote Desktop Protocol | Security 4624, Security 4625, RDP-RCM 1149, RDP-LSM 21, RDP-LSM 24, RDP-LSM 25 |
| [T1021.002](T1021.002/README.md) | Remote Services: SMB/Windows Admin Shares | Security 4624, Security 5140, Security 5145, Sysmon 3 |
| [T1071.001](T1071.001/README.md) | Application Layer Protocol: Web Protocols | Sysmon 3, Sysmon 22 |
| [T1486](T1486/README.md) | Data Encrypted for Impact | Sysmon 1, Sysmon 11, PowerShell 4104 |
| [T1078.003](T1078.003/README.md) | Valid Accounts: Local Accounts | Security 4624, Security 4625, Security 4672 |
| [T1110.003](T1110.003/README.md) | Brute Force: Password Spraying | Security 4625, Security 4624 |
| [T1552.001](T1552.001/README.md) | Unsecured Credentials: Credentials In Files | Sysmon 1, PowerShell 4104, Security 4663 |
| [T1531](T1531/README.md) | Account Access Removal | Security 4723, Security 4724, Security 4725, Security 4726, Security 4740 |
| [T1489](T1489/README.md) | Service Stop | System 7031, System 7034, System 7036, Sysmon 1 |
| [T1485](T1485/README.md) | Data Destruction | Sysmon 23, Sysmon 26, PowerShell 4104 |
| [T1570](T1570/README.md) | Lateral Tool Transfer | Security 5140, Security 5145, Sysmon 3, Sysmon 11 |
| [T1091](T1091/README.md) | Replication Through Removable Media | Security 6416, Sysmon 11 |
| [T1496](T1496/README.md) | Resource Hijacking | Sysmon 1, Sysmon 3, PowerShell 4104 |
| [T1573](T1573/README.md) | Encrypted Channel | Sysmon 3, PowerShell 4104 |
