# T1105 — Ingress Tool Transfer

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1105/)

**Level:** Intermediate · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Group process-related network and file-creation telemetry to identify transfer candidates. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Sysmon 1](../../06-event-catalog/sysmon-1.md) · [Sysmon 3](../../06-event-catalog/sysmon-3.md) · [Sysmon 11](../../06-event-catalog/sysmon-11.md) · [PowerShell 4104](../../06-event-catalog/powershell-4104.md)

## SPL — candidate search

```spl
index=* (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=1 OR EventCode=3 OR EventCode=11))
| stats values(Image) as Images values(DestinationIp) as Destinations values(TargetFilename) as Files values(EventCode) as Events by host ProcessGuid
| where isnotnull(Destinations) AND isnotnull(Files)
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Group process-related network and file-creation telemetry to identify transfer candidates. Use a verified index and bounded time range. |
| 2 | Aggregates the events into groups using the listed BY fields. count counts records, dc counts distinct field values, and values collects distinct observed values, not chronological order. |
| 3 | Keeps only rows satisfying the stated expression: `isnotnull(Destinations) AND isnotnull(Files)`. It evaluates fields available at this stage. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The `stats` output groups matching rows; values() lists distinct observed values and dc() counts distinct values.



## SOC interpretation and limitations

A process that has both network and file records is a candidate, not proof the file came from the destination. Confirm content provenance, timing and path.

## Potential false positives

Software installers, updates, browsers and backup agents. These examples require verification, not automatic exclusion.

## Investigation next steps

Inspect event order, destination, file path and provenance; shared process GUID does not prove transfer.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1105/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
