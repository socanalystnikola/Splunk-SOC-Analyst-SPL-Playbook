# Splunk fundamentals

[Home](../README.md)

Splunk indexes machine data as searchable events. Search & Reporting is the workspace for investigations. A SOC analyst searches existing telemetry, evaluates context, correlates evidence and records a conclusion.

| Term | Meaning |
|---|---|
| Index | Logical data store |
| Source | Origin label, often a file or event channel |
| Sourcetype | Parsing and extraction classification |
| Host | Reported origin; verify identity against event fields |
| Event | Individual indexed record |
| SPL | Search Processing Language |
| _time | Parsed event timestamp |
| _indextime | Indexing timestamp |

Start in Search & Reporting, set Last 15 minutes, and run:

```spl
index=* | stats count by index sourcetype source | sort 0 - count
```

Each row describes an available source, not an incident. If no events appear, check time, permissions and ingestion. Use Events to inspect raw context, Statistics for table output, and Visualization for charts.
