# T1489 — Service Stop

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1489/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review Service Control Manager state/termination records and stop-related commands. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[System 7031](../../06-event-catalog/system-7031.md) · [System 7034](../../06-event-catalog/system-7034.md) · [System 7036](../../06-event-catalog/system-7036.md) · [Sysmon 1](../../06-event-catalog/sysmon-1.md)

## SPL — candidate search

```spl
index=* (((source="WinEventLog:System" OR source="XmlWinEventLog:System" OR source="System") (EventCode=7031 OR EventCode=7034 OR EventCode=7036)) OR (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=1) ((Image="*sc.exe" OR Image="*net.exe") CommandLine="*stop*" OR Image="*taskkill.exe")))
| table _time host source EventCode Image CommandLine ProcessGuid ServiceName param1 param2
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review Service Control Manager state/termination records and stop-related commands. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `Image` — Executable path recorded by Sysmon.
- `CommandLine` — Arguments to the recorded process; inspect only authorized data.
- `ProcessGuid` — Sysmon process-lifetime correlation identifier.
- `ServiceName` — Service identity.
- `param1` — Provider-specific insertion parameter; inspect original event.
- `param2` — Provider-specific insertion parameter; inspect original event.

## SOC interpretation and limitations

A command is an intent indicator; SCM state events or service inventory provide independent outcome context. Security tools and authorized administrators can stop services.

## Potential false positives

Software updates, administrator maintenance and service failure. These examples require verification, not automatic exclusion.

## Investigation next steps

Correlate the service name and state transition with the process and approved change.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1489/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
