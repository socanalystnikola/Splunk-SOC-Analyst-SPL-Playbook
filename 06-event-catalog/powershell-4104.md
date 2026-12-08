# PowerShell Event 4104 — Script block logging

[Event catalog](README.md) · [Home](../README.md)

**Channel:** `Microsoft-Windows-PowerShell/Operational`  
**Provider family:** PowerShell

**Level:** Beginner · **Search type:** Event inspection

## What the record means

Script text may be split; not proof of completed execution.

## SPL — inspect event rows

```spl
index=* (source="*Microsoft-Windows-PowerShell/Operational*" (EventCode=4104))
| table _time host source EventCode ScriptBlockText ScriptBlockId MessageNumber MessageTotal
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
index=* (source="*Microsoft-Windows-PowerShell/Operational*" (EventCode=4104))
| stats count as Records by host
| sort 0 - Records
```

`table` displays event details; `stats` counts indexed records per host. Compare the reported host, event timestamp and provider before correlating.

**Key fields:** `ScriptBlockText`, `ScriptBlockId`, `MessageNumber`, `MessageTotal`. Fields can be absent or named differently depending on the add-on and event version. Inspect `fieldsummary` and the original channel. Do not expose sensitive values publicly.

## Related ATT&CK search lessons

[T1059.001](../16-attack-search-map/T1059.001/README.md), [T1105](../16-attack-search-map/T1105/README.md), [T1033](../16-attack-search-map/T1033/README.md), [T1082](../16-attack-search-map/T1082/README.md), [T1016](../16-attack-search-map/T1016/README.md), [T1087.001](../16-attack-search-map/T1087.001/README.md), [T1057](../16-attack-search-map/T1057/README.md), [T1047](../16-attack-search-map/T1047/README.md), [T1124](../16-attack-search-map/T1124/README.md), [T1069.001](../16-attack-search-map/T1069.001/README.md), [T1560.001](../16-attack-search-map/T1560.001/README.md), [T1005](../16-attack-search-map/T1005/README.md), [T1046](../16-attack-search-map/T1046/README.md), [T1486](../16-attack-search-map/T1486/README.md), [T1552.001](../16-attack-search-map/T1552.001/README.md), [T1485](../16-attack-search-map/T1485/README.md), [T1496](../16-attack-search-map/T1496/README.md), [T1573](../16-attack-search-map/T1573/README.md)

## Coverage check

Verify that the event channel exists, auditing or Sysmon filtering is configured, collection is enabled and the search range includes retained records. For System, Security and other channels validate provider and exact source in your deployment.

## Analyst decision

Report the observed event and its context, not a confirmed attack. For zero results, review the [troubleshooting guide](../22-troubleshooting/README.md). For related activity, use the linked technique lessons.
