# T1531 — Account Access Removal

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1531/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review password-change/reset, disabling, deletion and lockout events. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Security 4723](../../06-event-catalog/security-4723.md) · [Security 4724](../../06-event-catalog/security-4724.md) · [Security 4725](../../06-event-catalog/security-4725.md) · [Security 4726](../../06-event-catalog/security-4726.md) · [Security 4740](../../06-event-catalog/security-4740.md)

## SPL — candidate search

```spl
index=* (((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4723) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4724) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4725) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4726) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4740))
| table _time index host source sourcetype EventCode SubjectUserName TargetUserName TargetSid Keywords
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review password-change/reset, disabling, deletion and lockout events. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `SubjectUserName` — Actor recorded as requesting the action.
- `TargetUserName` — Account targeted by the authentication or account action.
- `TargetSid` — SID of the target security principal.
- `Keywords` — Audit classification where extracted.

## SOC interpretation and limitations

Eight records lacked parsed SID; local source had no matching retained records. No sabotage proven.

## Potential false positives

Password rotation, help desk work and routine offboarding. These examples require verification, not automatic exclusion.

## Investigation next steps

Verify actor, target SID, audit result and business impact; unsuccessful attempts are not completed actions.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1531/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
