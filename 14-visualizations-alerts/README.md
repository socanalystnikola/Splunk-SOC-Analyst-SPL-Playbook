# Visualizations, reports and alerts

[Home](../README.md)

Use `timechart` for a timeline and `stats` for a ranking.

```spl
index=* ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") (EventCode=4625))
| timechart span=1h count as FailedLogons
```

Select a line or column chart. The plotted counts are indexed events, not unique people. A saved report is a repeatable query; an alert evaluates a scheduled condition. Before enabling any notification, test against normal traffic, choose an appropriate time window and threshold, and document what an analyst should check. Avoid including raw credentials or full command lines in alert notifications. This repository does not enable alerts automatically.
