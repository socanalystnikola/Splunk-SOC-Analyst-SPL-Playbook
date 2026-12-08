# Security Event 4624 — Successful logon

[Event catalog](README.md) · [Home](../README.md)

**Channel:** `Security`  
**Provider family:** Security

**Level:** Beginner · **Search type:** Event inspection

## What the record means

A successful authentication is not account misuse.

## SPL — inspect event rows

```spl
index=* ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") (EventCode=4624))
| table _time host source EventCode TargetUserName TargetLogonId LogonType IpAddress
| sort 0 - _time
```

## Query explanation — line by line


| Line | What this step does |
|---|---|
| 1 | Searches permitted indexes for the specific channel, event IDs and optional field filters shown; replace the broad index selector with a verified index for routine use. |
| 2 | Selects and orders the listed fields for review; blank fields may reflect the event schema or extraction. |
| 3 | Orders rows by descending field order. The 0 removes the default result limit; use a short time range. |

## SPL — summarize volume

```spl
index=* ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") (EventCode=4624))
| stats count as Records by host
| sort 0 - Records
```

`table` displays event details; `stats` counts indexed records per host. Compare the reported host, event timestamp and provider before correlating.

**Key fields:** `TargetUserName`, `TargetLogonId`, `LogonType`, `IpAddress`. Fields can be absent or named differently depending on the add-on and event version. Inspect `fieldsummary` and the original channel. Do not expose sensitive values publicly.

## Related ATT&CK search lessons

[T1021.001](../16-attack-search-map/T1021.001/README.md), [T1021.002](../16-attack-search-map/T1021.002/README.md), [T1078.003](../16-attack-search-map/T1078.003/README.md), [T1110.003](../16-attack-search-map/T1110.003/README.md)

## Coverage check

Verify that the event channel exists, auditing or Sysmon filtering is configured, collection is enabled and the search range includes retained records. For System, Security and other channels validate provider and exact source in your deployment.

## Analyst decision

Report the observed event and its context, not a confirmed attack. For zero results, review the [troubleshooting guide](../22-troubleshooting/README.md). For related activity, use the linked technique lessons.
