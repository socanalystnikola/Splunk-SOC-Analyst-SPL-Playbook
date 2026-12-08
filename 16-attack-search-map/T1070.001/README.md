# T1070.001 — Indicator Removal: Clear Windows Event Logs

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1070/001/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review System 104 and Security 1102 log-clearing records. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Security 1102](../../06-event-catalog/security-1102.md) · [System 104](../../06-event-catalog/system-104.md)

## SPL — candidate search

```spl
index=* (((source="WinEventLog:System" OR source="XmlWinEventLog:System" OR source="System") EventCode=104) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=1102))
| table _time index host source sourcetype EventCode Channel SubjectUserName SubjectDomainName ClientProcessId
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review System 104 and Security 1102 log-clearing records. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `Channel` — Event log channel.
- `SubjectUserName` — Actor recorded as requesting the action.
- `SubjectDomainName` — Subject account authority.
- `ClientProcessId` — Client PID; beware PID reuse.

## SOC interpretation and limitations

Most individual attributions unresolved; PID reuse prevents naïve joining. Check the current ATT&CK matrix when tagging event-log clearing; the study ID is retained for continuity.

## Potential false positives

Authorized maintenance, troubleshooting or planned log management. These examples require verification, not automatic exclusion.

## Investigation next steps

Confirm the affected channel and audit actor; examine surrounding events and forwarder continuity without assuming evasion.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1070/001/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
