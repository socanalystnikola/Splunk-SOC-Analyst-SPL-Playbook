# T1071.001 — Application Layer Protocol: Web Protocols

[Technique directory](../README.md) · [Repository home](../../README.md) · [ATT&CK reference](https://attack.mitre.org/techniques/T1071/001/)

**Level:** Beginner · **Search type:** Candidate review / hunting

## Technique overview & SOC detection objective

Review HTTPS-port connections and DNS query metadata as web activity context. The search identifies review candidates, not a verdict.

## Required log sources and relevant Event IDs

The channels below are candidate sources; only those in the actual query are required to return its selected events. Linked events may provide additional corroboration.

[Sysmon 3](../../06-event-catalog/sysmon-3.md) · [Sysmon 22](../../06-event-catalog/sysmon-22.md)

## SPL — candidate search

```spl
index=* (((source="*Microsoft-Windows-Sysmon/Operational*" EventCode=3) DestinationPort=443) OR (source="*Microsoft-Windows-Sysmon/Operational*" EventCode=22))
| table _time index host source sourcetype EventCode Image ProcessGuid Protocol Initiated SourceIp DestinationIp DestinationPort QueryName QueryStatus QueryResults
| sort 0 - _time
```

[Copyable SPL file](01-candidate-search.spl). Start with a short time range and the correct index. The source filter assumes channel-bearing source names; validate yours first. The initial search selects records; the pipe either displays key fields or aggregates matching records into groups.

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Selects the source and event filters shown. Review HTTPS-port connections and DNS query metadata as web activity context. Use a verified index and bounded time range. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## Result interpretation

Use `_time`, `host` and `source` to establish when, where and from which provider each record originated. The displayed event-specific fields are:

- `Image` — Executable path recorded by Sysmon.
- `ProcessGuid` — Sysmon process-lifetime correlation identifier.
- `Protocol` — Recorded transport protocol.
- `Initiated` — Whether the process initiated the connection.
- `SourceIp` — Connection source address.
- `DestinationIp` — Connection destination address.
- `DestinationPort` — Transport-layer destination port; does not prove protocol.
- `QueryName` — DNS name queried.
- `QueryStatus` — DNS query result code.
- `QueryResults` — Returned DNS answers, when present.

## SOC interpretation and limitations

Normal web traffic is not proof of C2; port alone is insufficient.

## Potential false positives

Web browsers, updates, cloud clients and proxies. These examples require verification, not automatic exclusion.

## Investigation next steps

Check application, destination context and network evidence; port 443 does not prove HTTP or C2.

## Analyst conclusion

Inspect representative records, check expected administrative activity, and pivot using the applicable event references above. Correlate process GUIDs or account SIDs where appropriate. Avoid publishing command lines, usernames, file contents or destination identities. No match is not proof of absence.

## Official references

- [MITRE ATT&CK technique](https://attack.mitre.org/techniques/T1071/001/) (check current classification).
- [Splunk command quick reference](https://help.splunk.com/?resourceId=Splunk_SearchReference_ListOfSearchCommands)
- [Windows audit event reference](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

[Back to technique directory](../README.md)
