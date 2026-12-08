# T1110.003 — Brute Force: Password Spraying

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1110/003/)

**Level:** Intermediate · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Group failed authentications by source, host and five-minute bucket to find multi-account failure patterns. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Security 4625](../../06-event-catalog/security-4625.md) · [Security 4624](../../06-event-catalog/security-4624.md)

## SPL — candidate search

```spl
index=* ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") (EventCode=4625))
| eval src=coalesce(IpAddress,SourceIP,SourceIp)
| where isnotnull(src) AND src!="-" AND src!=""
| bin _time span=5m
| stats count as Failures dc(TargetUserName) as UniqueUsers values(TargetUserName) as Accounts by _time host src
| where UniqueUsers>=3
| sort 0 - Failures
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Group failed authentications by source, host and five-minute bucket to find multi-account failure patterns. Use a verified index and bounded time range. |
| 2 | Creates src from the first non-null candidate field; empty strings or placeholders may still require cleaning. |
| 3 | Keeps only rows satisfying the stated expression: `isnotnull(src) AND src!="-" AND src!=""`. It evaluates fields available at this stage. |
| 4 | Aligns event times into fixed five-minute buckets; patterns may cross bucket boundaries. |
| 5 | Aggregates the events into groups using the listed BY fields. count counts records, dc counts distinct field values, and values collects distinct observed values, not chronological order. |
| 6 | Keeps only rows satisfying the stated expression: `UniqueUsers>=3`. It evaluates fields available at this stage. |
| 7 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The `stats` output groups matching rows; values() lists distinct observed values and dc() counts distinct values.



## SOC interpretation and limitations

Three accounts per five-minute fixed bucket is a teaching threshold; boundary effects split activity. A shared source can be NAT or a proxy. Failed logons never reveal the attempted password. Check subsequent successes separately.

## Potential false positives

Shared NAT or proxies, application misconfiguration, automated service attempts. These examples require verification, not automatic exclusion.

## Investigation next steps

Inspect actual failure codes and later successes; the attempted password is not logged.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1110/003/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
