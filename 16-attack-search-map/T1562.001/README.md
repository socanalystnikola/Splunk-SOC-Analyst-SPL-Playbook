# T1562.001 — Impair Defenses: Disable or Modify Tools

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1562/001/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review Defender configuration change and real-time protection disabled events (study mapping). The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Defender 5001](../../06-event-catalog/defender-5001.md) · [Defender 5007](../../06-event-catalog/defender-5007.md) · [Sysmon 1](../../06-event-catalog/sysmon-1.md)

## SPL — candidate search

```spl
index=* ((source="*Microsoft-Windows-Windows Defender/Operational*" EventCode=5007) OR (source="*Microsoft-Windows-Windows Defender/Operational*" EventCode=5001))
| table _time index host source sourcetype EventCode OldValue NewValue ProductName
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review Defender configuration change and real-time protection disabled events (study mapping). Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `OldValue` — Previous configuration value.
- `NewValue` — New configuration value.
- `ProductName` — Product reporting the event.

## SOC interpretation and limitations

No impairment established. ATT&CK taxonomy may differ from the study mapping. This ID is retained for compatibility with the original study mapping; consult current ATT&CK taxonomy (T1685 family) before operational tagging.

## Potential false positives

Policy deployment, authorized maintenance and product updates. These examples require verification, not automatic exclusion.

## Investigation next steps

Verify exact configuration change, state and authorization; consult current ATT&CK mapping before operational tagging.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1562/001/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
