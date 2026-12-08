# T1547.001 — Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1547/001/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review registry value sets in broad Run/startup-related paths. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Sysmon 11](../../06-event-catalog/sysmon-11.md) · [Sysmon 12](../../06-event-catalog/sysmon-12.md) · [Sysmon 13](../../06-event-catalog/sysmon-13.md) · [Sysmon 14](../../06-event-catalog/sysmon-14.md)

## SPL — candidate search

```spl
index=* (source="*Microsoft-Windows-Sysmon/Operational*" EventCode=13) (TargetObject="*CurrentVersion*Run*" OR TargetObject="*Startup*")
| table _time index host source sourcetype EventCode Image TargetObject Details ProcessGuid User
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review registry value sets in broad Run/startup-related paths. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `Image` — Executable path recorded by Sysmon.
- `TargetObject` — Registry object involved in the operation.
- `Details` — New registry value data where available.
- `ProcessGuid` — Sysmon process-lifetime correlation identifier.
- `User` — Security principal associated with the process.

## SOC interpretation and limitations

No persistence success or original export established in the available evidence.

## Potential false positives

Software configuration, updater registration and normal logon helpers. These examples require verification, not automatic exclusion.

## Investigation next steps

Verify the exact autostart location and value; corroborate subsequent execution, and avoid treating every matching registry path as persistence.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1547/001/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
