# T1570 — Lateral Tool Transfer

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1570/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review SMB share/access records and TCP/445 connections as potential movement context. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Security 5140](../../06-event-catalog/security-5140.md) · [Security 5145](../../06-event-catalog/security-5145.md) · [Sysmon 3](../../06-event-catalog/sysmon-3.md) · [Sysmon 11](../../06-event-catalog/sysmon-11.md)

## SPL — candidate search

```spl
index=* (((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") (EventCode=5140 OR EventCode=5145)) OR (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=3) DestinationPort=445))
| table _time host source EventCode ShareName RelativeTargetName IpAddress AccessMask Image SourceIp DestinationIp ProcessGuid
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review SMB share/access records and TCP/445 connections as potential movement context. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `ShareName` — SMB share name.
- `RelativeTargetName` — Requested path relative to the share.
- `IpAddress` — Source address extracted from the Windows Security record.
- `AccessMask` — Requested/recorded access rights; not necessarily transfer completion.
- `Image` — Executable path recorded by Sysmon.
- `SourceIp` — Connection source address.
- `DestinationIp` — Connection destination address.
- `ProcessGuid` — Sysmon process-lifetime correlation identifier.

## SOC interpretation and limitations

SMB access or port 445 alone does not prove file transfer. Correlate endpoint file creation, transfer direction, share audit and independent source/destination evidence. Loopback is not lateral movement.

## Potential false positives

File sharing, backups, software distribution and IT support. These examples require verification, not automatic exclusion.

## Investigation next steps

Correlate both endpoints, specific file and independently verified transfer; connection alone proves no transfer.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1570/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
