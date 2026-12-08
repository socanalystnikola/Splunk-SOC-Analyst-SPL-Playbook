# T1046 — Network Service Discovery

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1046/)

**Level:** Intermediate · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Group initiated network connections by time, process image and host to review destination breadth. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Sysmon 1](../../06-event-catalog/sysmon-1.md) · [Sysmon 3](../../06-event-catalog/sysmon-3.md) · [PowerShell 4104](../../06-event-catalog/powershell-4104.md)

## SPL — candidate search

```spl
index=* (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=3) Initiated=true)
| bin _time span=5m
| stats dc(DestinationPort) as UniquePorts dc(DestinationIp) as UniqueHosts count as Connections by _time host Image
| sort 0 - UniquePorts
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Group initiated network connections by time, process image and host to review destination breadth. Use a verified index and bounded time range. |
| 2 | Aligns event times into fixed five-minute buckets; patterns may cross bucket boundaries. |
| 3 | Aggregates the events into groups using the listed BY fields. count counts records, dc counts distinct field values, and values collects distinct observed values, not chronological order. |
| 4 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The `stats` output groups matching rows; values() lists distinct observed values and dc() counts distinct values.



## SOC interpretation and limitations

Distinct ports and hosts indicate breadth, not intent. Baseline approved scanners and management tools. Sysmon cannot show every failed connection attempt.

## Potential false positives

Monitoring systems, inventory agents, browsers and management software. These examples require verification, not automatic exclusion.

## Investigation next steps

Compare with known baseline and approved scanning; inspect process and individual network records rather than relying on distinct ports.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1046/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
