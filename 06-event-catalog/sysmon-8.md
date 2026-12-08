# Sysmon Event 8 — CreateRemoteThread

[Event catalog](README.md) · [Home](../README.md)

**Channel:** `Microsoft-Windows-Sysmon/Operational`  
**Provider family:** Sysmon

**Level:** Beginner · **Search type:** Event inspection

## What the record means

Cross-process thread creation requires context.

## SPL — inspect event rows

```spl
index=* (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=8))
| table _time host source EventCode SourceImage TargetImage SourceProcessGuid TargetProcessGuid StartAddress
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
index=* (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=8))
| stats count as Records by host
| sort 0 - Records
```

`table` displays event details; `stats` counts indexed records per host. Compare the reported host, event timestamp and provider before correlating.

**Key fields:** `SourceImage`, `TargetImage`, `SourceProcessGuid`, `TargetProcessGuid`, `StartAddress`. Fields can be absent or named differently depending on the add-on and event version. Inspect `fieldsummary` and the original channel. Do not expose sensitive values publicly.

## Related ATT&CK search lessons

Supplemental telemetry; use when appropriate to your investigation.

## Coverage check

Verify that the event channel exists, auditing or Sysmon filtering is configured, collection is enabled and the search range includes retained records. For System, Security and other channels validate provider and exact source in your deployment.

## Analyst decision

Report the observed event and its context, not a confirmed attack. For zero results, review the [troubleshooting guide](../22-troubleshooting/README.md). For related activity, use the linked technique lessons.
