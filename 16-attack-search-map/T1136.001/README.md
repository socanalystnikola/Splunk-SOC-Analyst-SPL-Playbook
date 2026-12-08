# T1136.001 — Create Account: Local Account

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1136/001/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review account creation and deletion as lifecycle context. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Security 4720](../../06-event-catalog/security-4720.md) · [Security 4726](../../06-event-catalog/security-4726.md)

## SPL — candidate search

```spl
index=* (((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4720) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4726))
| table _time index host source sourcetype EventCode SubjectUserName TargetUserName TargetSid
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review account creation and deletion as lifecycle context. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `SubjectUserName` — Actor recorded as requesting the action.
- `TargetUserName` — Account targeted by the authentication or account action.
- `TargetSid` — SID of the target security principal.

## SOC interpretation and limitations

No matching retained local records; purpose and authorization require context.

## Potential false positives

Provisioning, testing and offboarding. These examples require verification, not automatic exclusion.

## Investigation next steps

Determine the local account authority and target SID; deletion is lifecycle context, not account creation.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1136/001/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
