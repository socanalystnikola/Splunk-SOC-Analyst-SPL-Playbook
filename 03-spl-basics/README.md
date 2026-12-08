# SPL search language from zero

[Home](../README.md)

![SPL pipeline from search to interpretation](../assets/spl-pipeline.svg)

The pipe `|` sends results into the next command. The initial search filters raw events; transforming commands produce new rows and fields.

```spl
index=* source="*Sysmon/Operational*" EventCode=1
| table _time host Image ParentImage CommandLine ProcessGuid
| sort 0 - _time
```

1. Filter to the Sysmon channel and process creation.
2. `table` chooses columns; `sort 0` sorts all returned rows.
3. Inspect the parent process and context. The process name alone proves only that the process was recorded.

```spl
index=* (source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") EventCode=4625
| stats count as Failures by host TargetUserName
| sort 0 - Failures
```

`stats` collapses records into groups. `count` counts rows, not necessarily unique attempts. See [command reference](../15-command-reference/README.md).
