# T1091 — Replication Through Removable Media

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1091/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review external device recognition as a prerequisite context signal. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Security 6416](../../06-event-catalog/security-6416.md) · [Sysmon 11](../../06-event-catalog/sysmon-11.md)

## SPL — candidate search

```spl
index=* ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") (EventCode=6416))
| table _time host source EventCode DeviceId DeviceDescription ClassName SubjectUserName
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review external device recognition as a prerequisite context signal. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `DeviceId` — Identifier of recognized hardware.
- `DeviceDescription` — Reported device description.
- `ClassName` — Device class.
- `SubjectUserName` — Actor recorded as requesting the action.

## SOC interpretation and limitations

Device recognition is a prerequisite signal; check device type, mount evidence and file creation on verified removable storage. No event does not prove no devices were used.

## Potential false positives

Authorized USB peripherals, maintenance and ordinary hardware recognition. These examples require verification, not automatic exclusion.

## Investigation next steps

Confirm the device class and storage access independently; device recognition alone proves no replication.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1091/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
