# T1560.001 — Archive Collected Data: Archive via Utility

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1560/001/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review archive utilities and archive-related PowerShell code. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Sysmon 1](../../06-event-catalog/sysmon-1.md) · [Sysmon 11](../../06-event-catalog/sysmon-11.md) · [PowerShell 4104](../../06-event-catalog/powershell-4104.md)

## SPL — candidate search

```spl
index=* (((source="*Microsoft-Windows-Sysmon/Operational*" EventCode=1) (Image="*makecab.exe" OR Image="*7z.exe")) OR ((source="*Microsoft-Windows-PowerShell/Operational*" EventCode=4104) (ScriptBlockText="*ZipFile*" OR ScriptBlockText="*Compress-Archive*")))
| table _time index host source sourcetype EventCode Image CommandLine ParentImage ProcessGuid ScriptBlockText ScriptBlockId
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review archive utilities and archive-related PowerShell code. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `Image` — Executable path recorded by Sysmon.
- `CommandLine` — Arguments to the recorded process; inspect only authorized data.
- `ParentImage` — Path of the immediate parent process.
- `ProcessGuid` — Sysmon process-lifetime correlation identifier.
- `ScriptBlockText` — Logged PowerShell source text, not execution output.
- `ScriptBlockId` — Identifier for the script block; not an invocation identifier.

## SOC interpretation and limitations

No archive file-creation event was confirmed in the current exercise; no exfiltration.

## Potential false positives

Backups, deployments, compression and log rotation. These examples require verification, not automatic exclusion.

## Investigation next steps

Determine input scope, output archive and context; archive creation does not imply exfiltration.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1560/001/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
