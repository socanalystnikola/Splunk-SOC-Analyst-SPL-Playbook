# T1078.003 — Valid Accounts: Local Accounts

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1078/003/)

**Level:** Intermediate · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Correlate successful logons and special-privilege records under the same host and session ID. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Security 4624](../../06-event-catalog/security-4624.md) · [Security 4625](../../06-event-catalog/security-4625.md) · [Security 4672](../../06-event-catalog/security-4672.md)

## SPL — candidate search

```spl
index=* ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") (EventCode=4624 OR EventCode=4672))
| eval LogonId=coalesce(TargetLogonId,SubjectLogonId)
| eval Account=coalesce(TargetUserName,SubjectUserName)
| where isnotnull(LogonId) AND LogonId!="0x3e7" AND LogonId!="0x0"
| stats values(EventCode) as EventCodes values(Account) as Accounts values(LogonType) as LogonTypes values(PrivilegeList) as Privileges by host LogonId
| where mvcount(EventCodes)>1
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Correlate successful logons and special-privilege records under the same host and session ID. Use a verified index and bounded time range. |
| 2 | Creates LogonId from the first non-null candidate field; empty strings or placeholders may still require cleaning. |
| 3 | Creates Account from the first non-null candidate field; empty strings or placeholders may still require cleaning. |
| 4 | Keeps only rows satisfying the stated expression: `isnotnull(LogonId) AND LogonId!="0x3e7" AND LogonId!="0x0"`. It evaluates fields available at this stage. |
| 5 | Aggregates the events into groups using the listed BY fields. count counts records, dc counts distinct field values, and values collects distinct observed values, not chronological order. |
| 6 | Keeps only rows satisfying the stated expression: `mvcount(EventCodes)>1`. It evaluates fields available at this stage. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The `stats` output groups matching rows; values() lists distinct observed values and dc() counts distinct values.



## SOC interpretation and limitations

Scope to one host and boot window. Logon IDs may be reused across restarts. Privileged session events are often expected; this search does not establish misuse. Normalize hex case if applicable.

## Potential false positives

Routine elevated administrator sessions and service activity. These examples require verification, not automatic exclusion.

## Investigation next steps

Check account authority, logon type, source and boot window; privileges do not prove an account was abused.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1078/003/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
