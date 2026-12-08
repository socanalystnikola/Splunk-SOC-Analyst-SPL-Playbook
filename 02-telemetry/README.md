# Data sources and Windows telemetry

[Home](../README.md)

![Windows telemetry collection and analysis flow](../assets/telemetry-flow.svg)

Windows Security records logons and account auditing; System records service and event-log activity. PowerShell Operational records script blocks when configured. Sysmon adds process, network, file, registry and other configured telemetry. Universal Forwarder transports selected data; it does not create the events. An index called `sysmon` can contain multiple providers.

```spl
index=* | stats count by source sourcetype | sort 0 - count
```

Use the [event catalog](../06-event-catalog/README.md) for precise channel and field mappings. If your source does not expose the channel name, identify the actual source value or extracted Channel field before replacing the examples.
