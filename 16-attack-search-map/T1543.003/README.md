# T1543.003 — Create or Modify System Process: Windows Service

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1543/003/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review service installation events from System and Security. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[System 7045](../../06-event-catalog/system-7045.md) · [Security 4697](../../06-event-catalog/security-4697.md) · [Sysmon 1](../../06-event-catalog/sysmon-1.md)

## SPL — candidate search

```spl
index=* (((source="WinEventLog:System" OR source="XmlWinEventLog:System" OR source="System") EventCode=7045) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4697))
| table _time index host source sourcetype EventCode ServiceName ServiceFileName ImagePath ServiceType StartType AccountName
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review service installation events from System and Security. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `ServiceName` — Service identity.
- `ServiceFileName` — Service executable or command path.
- `ImagePath` — Configured service executable path.
- `ServiceType` — Type of service.
- `StartType` — Configured start mode.
- `AccountName` — Service execution account.

## SOC interpretation and limitations

Installation alone is not proof of execution; event 4697 not verified.

## Potential false positives

Software installation, drivers and approved monitoring agents. These examples require verification, not automatic exclusion.

## Investigation next steps

Compare service executable, account, start type and signer with approved change; installation alone is not malicious persistence.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1543/003/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
