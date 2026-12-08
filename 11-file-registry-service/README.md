# File, registry, service and task activity

[Home](../README.md)

Files: Sysmon 11 (creation), 23/26 (deletion); registry: 12–14; services: System 7045 and 7036; tasks: Security 4698/4702 and Task Scheduler 200/201. Separate action from outcome.

```spl
index=* (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=11 OR EventCode=12 OR EventCode=13 OR EventCode=14 OR EventCode=23 OR EventCode=26))
| stats values(TargetFilename) as Files values(TargetObject) as Registry values(EventCode) as Events by host ProcessGuid Image
```

A registry change does not prove persistence. A task registration does not prove execution. A service install does not prove its process started. Review independent confirmation; missing file delete events may reflect configuration.
