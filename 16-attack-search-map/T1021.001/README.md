# T1021.001 — Remote Services: Remote Desktop Protocol

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1021/001/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review RDP authentication, successful remote-interactive logons and session transitions. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Security 4624](../../06-event-catalog/security-4624.md) · [Security 4625](../../06-event-catalog/security-4625.md) · [RDP-RCM 1149](../../06-event-catalog/rdp-rcm-1149.md) · [RDP-LSM 21](../../06-event-catalog/rdp-lsm-21.md) · [RDP-LSM 24](../../06-event-catalog/rdp-lsm-24.md) · [RDP-LSM 25](../../06-event-catalog/rdp-lsm-25.md)

## SPL — candidate search

```spl
index=* ((source="*Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational*" EventCode=1149) OR (((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4624) LogonType=10) OR (source="*Microsoft-Windows-TerminalServices-LocalSessionManager/Operational*" EventCode=24) OR (source="*Microsoft-Windows-TerminalServices-LocalSessionManager/Operational*" EventCode=25))
| table _time index host source sourcetype EventCode TargetUserName LogonType TargetLogonId IpAddress SourceIP SessionID
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review RDP authentication, successful remote-interactive logons and session transitions. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `TargetUserName` — Account targeted by the authentication or account action.
- `LogonType` — Windows authentication category.
- `TargetLogonId` — Identifier of the new/target session.
- `IpAddress` — Source address extracted from the Windows Security record.
- `SourceIP` — Alternate extracted source-address field.
- `SessionID` — RDP session identifier.

## SOC interpretation and limitations

An authenticated session is not itself lateral compromise.

## Potential false positives

Remote support, administrators and scheduled maintenance. These examples require verification, not automatic exclusion.

## Investigation next steps

Correlate endpoint, user, source and session time; 1149 alone is not proof of a full desktop session.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1021/001/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
