# T1003.001 — OS Credential Dumping: LSASS Memory

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1003/001/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Inspect access to the LSASS process; access rights are not proof of dumped credentials. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Sysmon 10](../../06-event-catalog/sysmon-10.md)

## SPL — candidate search

```spl
index=* (source="*Microsoft-Windows-Sysmon/Operational*" EventCode=10) TargetImage="*lsass.exe"
| table _time index host source sourcetype EventCode SourceImage TargetImage GrantedAccess SourceProcessGuid TargetProcessGuid CallTrace
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Inspect access to the LSASS process; access rights are not proof of dumped credentials. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `SourceImage` — Process initiating an access operation.
- `TargetImage` — Process receiving the access operation.
- `GrantedAccess` — Hexadecimal access-rights mask; not a read result.
- `SourceProcessGuid` — Correlation identifier for the accessing process.
- `TargetProcessGuid` — Correlation identifier for the accessed process.
- `CallTrace` — Recorded call stack associated with the access.

## SOC interpretation and limitations

No sampled mask contained VM_READ; no dump or credential theft demonstrated.

## Potential false positives

Security tools, diagnostics and authorized administrative inspection. These examples require verification, not automatic exclusion.

## Investigation next steps

Check SourceImage, signature, GrantedAccess and source process ancestry; seek endpoint evidence of a dump.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1003/001/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
