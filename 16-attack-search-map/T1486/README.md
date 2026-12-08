# T1486 — Data Encrypted for Impact

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1486/)

**Level:** Intermediate · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review bursts of distinct file creation by a process as a weak impact indicator. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Sysmon 1](../../06-event-catalog/sysmon-1.md) · [Sysmon 11](../../06-event-catalog/sysmon-11.md) · [PowerShell 4104](../../06-event-catalog/powershell-4104.md)

## SPL — candidate search

```spl
index=* (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=11))
| bin _time span=5m
| stats dc(TargetFilename) as DistinctFiles values(Image) as Image by _time host ProcessGuid
| where DistinctFiles>=20
| sort 0 - DistinctFiles
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review bursts of distinct file creation by a process as a weak impact indicator. Use a verified index and bounded time range. |
| 2 | Aligns event times into fixed five-minute buckets; patterns may cross bucket boundaries. |
| 3 | Aggregates the events into groups using the listed BY fields. count counts records, dc counts distinct field values, and values collects distinct observed values, not chronological order. |
| 4 | Keeps only rows satisfying the stated expression: `DistinctFiles>=20`. It evaluates fields available at this stage. |
| 5 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The `stats` output groups matching rows; values() lists distinct observed values and dc() counts distinct values.



## SOC interpretation and limitations

Twenty distinct files per five minutes is an illustrative starting threshold. Tune against backups and software deployment; file creation is not encryption. Review actual file changes and endpoint evidence.

## Potential false positives

Backups, extraction, compilation and deployment. These examples require verification, not automatic exclusion.

## Investigation next steps

Look for independent evidence of encryption or mass file modification, file types, process and user; creations alone cannot establish ransomware.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1486/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
