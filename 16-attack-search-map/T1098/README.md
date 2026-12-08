# T1098 — Account Manipulation

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1098/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review account state, rename, change and local-group membership audit events. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Security 4722](../../06-event-catalog/security-4722.md) · [Security 4724](../../06-event-catalog/security-4724.md) · [Security 4725](../../06-event-catalog/security-4725.md) · [Security 4732](../../06-event-catalog/security-4732.md) · [Security 4733](../../06-event-catalog/security-4733.md) · [Security 4738](../../06-event-catalog/security-4738.md) · [Security 4781](../../06-event-catalog/security-4781.md)

## SPL — candidate search

```spl
index=* (((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4738) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4722) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4732) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4733) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4725) OR ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4781))
| table _time index host source sourcetype EventCode SubjectUserName TargetUserName TargetSid MemberName MemberSid
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review account state, rename, change and local-group membership audit events. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `SubjectUserName` — Actor recorded as requesting the action.
- `TargetUserName` — Account targeted by the authentication or account action.
- `TargetSid` — SID of the target security principal.
- `MemberName` — Name of the member if resolved.
- `MemberSid` — SID of the member added or removed.

## SOC interpretation and limitations

Four paired membership changes; account changes alone do not prove abuse.

## Potential false positives

Approved provisioning, privilege reviews and offboarding. These examples require verification, not automatic exclusion.

## Investigation next steps

Identify the actual member SID for group changes and match account/change authorization.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1098/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
