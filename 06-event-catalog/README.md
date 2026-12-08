# Windows Event ID reference

[Home](../README.md)

![Event reference distribution by provider](../assets/event-catalog-coverage.svg)

Event IDs are local to a provider/channel. Event 1 from Sysmon is not an arbitrary Windows Event 1. Select a row to open a dedicated lesson.

## Sysmon

`Microsoft-Windows-Sysmon/Operational`

| Event ID | Meaning |
|---:|---|
| [1](sysmon-1.md) | Process creation |
| [2](sysmon-2.md) | File creation time changed |
| [3](sysmon-3.md) | Network connection |
| [4](sysmon-4.md) | Sysmon service state |
| [5](sysmon-5.md) | Process terminated |
| [6](sysmon-6.md) | Driver loaded |
| [7](sysmon-7.md) | Image loaded |
| [8](sysmon-8.md) | CreateRemoteThread |
| [9](sysmon-9.md) | Raw access read |
| [10](sysmon-10.md) | Process access |
| [11](sysmon-11.md) | File created |
| [12](sysmon-12.md) | Registry object create or delete |
| [13](sysmon-13.md) | Registry value set |
| [14](sysmon-14.md) | Registry rename |
| [15](sysmon-15.md) | File stream created |
| [16](sysmon-16.md) | Sysmon configuration changed |
| [17](sysmon-17.md) | Named pipe created |
| [18](sysmon-18.md) | Named pipe connected |
| [19](sysmon-19.md) | WMI event filter |
| [20](sysmon-20.md) | WMI event consumer |
| [21](sysmon-21.md) | WMI binding |
| [22](sysmon-22.md) | DNS query |
| [23](sysmon-23.md) | File deletion archived |
| [24](sysmon-24.md) | Clipboard change |
| [25](sysmon-25.md) | Process tampering |
| [26](sysmon-26.md) | File deletion detected |
| [29](sysmon-29.md) | Executable file detected |

## Security

`Security`

| Event ID | Meaning |
|---:|---|
| [1102](security-1102.md) | Security audit log cleared |
| [4624](security-4624.md) | Successful logon |
| [4625](security-4625.md) | Failed logon |
| [4634](security-4634.md) | Logoff |
| [4647](security-4647.md) | User initiated logoff |
| [4648](security-4648.md) | Explicit credentials used |
| [4672](security-4672.md) | Special privileges assigned |
| [4688](security-4688.md) | Process creation |
| [4697](security-4697.md) | Service installed |
| [4698](security-4698.md) | Scheduled task created |
| [4699](security-4699.md) | Scheduled task deleted |
| [4700](security-4700.md) | Scheduled task enabled |
| [4701](security-4701.md) | Scheduled task disabled |
| [4702](security-4702.md) | Scheduled task updated |
| [4719](security-4719.md) | Audit policy changed |
| [4720](security-4720.md) | User account created |
| [4722](security-4722.md) | User account enabled |
| [4723](security-4723.md) | Password change attempted |
| [4724](security-4724.md) | Password reset attempted |
| [4725](security-4725.md) | User account disabled |
| [4726](security-4726.md) | User account deleted |
| [4732](security-4732.md) | Member added to local security group |
| [4733](security-4733.md) | Member removed from local security group |
| [4738](security-4738.md) | User account changed |
| [4740](security-4740.md) | User account locked out |
| [4776](security-4776.md) | Credential validation |
| [4781](security-4781.md) | Account name changed |
| [4800](security-4800.md) | Workstation locked |
| [4801](security-4801.md) | Workstation unlocked |
| [5140](security-5140.md) | Network share accessed |
| [5145](security-5145.md) | Detailed share access check |
| [4663](security-4663.md) | Object access |
| [6416](security-6416.md) | External device recognized |

## System

`System`

| Event ID | Meaning |
|---:|---|
| [104](system-104.md) | Event log cleared |
| [7031](system-7031.md) | Service terminated unexpectedly |
| [7034](system-7034.md) | Service terminated unexpectedly |
| [7035](system-7035.md) | Service control sent |
| [7036](system-7036.md) | Service entered state |
| [7040](system-7040.md) | Service start type changed |
| [7045](system-7045.md) | Service installed |

## PowerShell

`Microsoft-Windows-PowerShell/Operational`

| Event ID | Meaning |
|---:|---|
| [4103](powershell-4103.md) | Module logging |
| [4104](powershell-4104.md) | Script block logging |

## Windows Defender

`Microsoft-Windows-Windows Defender/Operational`

| Event ID | Meaning |
|---:|---|
| [5001](defender-5001.md) | Real-time protection disabled |
| [5007](defender-5007.md) | Configuration changed |
| [1116](defender-1116.md) | Threat detected |
| [1117](defender-1117.md) | Action taken |

## TerminalServices RemoteConnectionManager

`Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational`

| Event ID | Meaning |
|---:|---|
| [1149](rdp-rcm-1149.md) | RDP user authentication succeeded |

## TerminalServices LocalSessionManager

`Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`

| Event ID | Meaning |
|---:|---|
| [21](rdp-lsm-21.md) | Session logon succeeded |
| [22](rdp-lsm-22.md) | Shell start notification |
| [24](rdp-lsm-24.md) | Session disconnected |
| [25](rdp-lsm-25.md) | Session reconnection succeeded |

## WMI-Activity

`Microsoft-Windows-WMI-Activity/Operational`

| Event ID | Meaning |
|---:|---|
| [5857](wmi-5857.md) | WMI provider activity |
| [5858](wmi-5858.md) | WMI operation error |
| [5861](wmi-5861.md) | Permanent event subscription activity |

## TaskScheduler

`Microsoft-Windows-TaskScheduler/Operational`

| Event ID | Meaning |
|---:|---|
| [106](task-scheduler-106.md) | Task registered |
| [140](task-scheduler-140.md) | Task updated |
| [200](task-scheduler-200.md) | Action started |
| [201](task-scheduler-201.md) | Action completed |
