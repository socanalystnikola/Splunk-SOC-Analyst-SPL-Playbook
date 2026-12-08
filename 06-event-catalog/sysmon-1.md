# Sysmon Event 1 — Process creation

[Event catalog](README.md) · [Home](../README.md)

**Channel:** `Microsoft-Windows-Sysmon/Operational`  
**Provider family:** Sysmon

**Level:** Beginner · **Search type:** Event inspection

## What the record means

A process was launched; inspect ancestry and command context.

## SPL — inspect event rows

```spl
index=* (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=1))
| table _time host source EventCode Image CommandLine ParentImage ParentProcessGuid ProcessGuid ProcessId User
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
index=* (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=1))
| stats count as Records by host
| sort 0 - Records
```

`table` displays event details; `stats` counts indexed records per host. Compare the reported host, event timestamp and provider before correlating.

**Key fields:** `Image`, `CommandLine`, `ParentImage`, `ParentProcessGuid`, `ProcessGuid`, `ProcessId`, `User`. Fields can be absent or named differently depending on the add-on and event version. Inspect `fieldsummary` and the original channel. Do not expose sensitive values publicly.

## Related ATT&CK search lessons

[T1204.002](../16-attack-search-map/T1204.002/README.md), [T1059.001](../16-attack-search-map/T1059.001/README.md), [T1105](../16-attack-search-map/T1105/README.md), [T1033](../16-attack-search-map/T1033/README.md), [T1082](../16-attack-search-map/T1082/README.md), [T1016](../16-attack-search-map/T1016/README.md), [T1087.001](../16-attack-search-map/T1087.001/README.md), [T1057](../16-attack-search-map/T1057/README.md), [T1053.005](../16-attack-search-map/T1053.005/README.md), [T1218.011](../16-attack-search-map/T1218.011/README.md), [T1047](../16-attack-search-map/T1047/README.md), [T1124](../16-attack-search-map/T1124/README.md), [T1069.001](../16-attack-search-map/T1069.001/README.md), [T1560.001](../16-attack-search-map/T1560.001/README.md), [T1113](../16-attack-search-map/T1113/README.md), [T1018](../16-attack-search-map/T1018/README.md), [T1046](../16-attack-search-map/T1046/README.md), [T1562.001](../16-attack-search-map/T1562.001/README.md), [T1543.003](../16-attack-search-map/T1543.003/README.md), [T1486](../16-attack-search-map/T1486/README.md), [T1552.001](../16-attack-search-map/T1552.001/README.md), [T1489](../16-attack-search-map/T1489/README.md), [T1496](../16-attack-search-map/T1496/README.md)

## Coverage check

Verify that the event channel exists, auditing or Sysmon filtering is configured, collection is enabled and the search range includes retained records. For System, Security and other channels validate provider and exact source in your deployment.

## Analyst decision

Report the observed event and its context, not a confirmed attack. For zero results, review the [troubleshooting guide](../22-troubleshooting/README.md). For related activity, use the linked technique lessons.
