# Process and parent-child analysis

[Home](../README.md)

![Process correlation workflow](../assets/process-pivot.svg)

Use Sysmon 1 or Security 4688 (different schema). `Image` is the executable, `CommandLine` its arguments, `ParentImage` immediate parent and `ProcessGuid` the process-lifetime identifier. PID alone can be reused.

```spl
index=* (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=1))
| stats count as Launches values(CommandLine) as Commands by host ParentImage Image
| sort 0 - Launches
```

A process tree is investigative context. Parent and child may both be legitimate. Pivot on `ProcessGuid` and `ParentProcessGuid` within the same endpoint. Use [Sysmon 1](../06-event-catalog/sysmon-1.md) for details.
