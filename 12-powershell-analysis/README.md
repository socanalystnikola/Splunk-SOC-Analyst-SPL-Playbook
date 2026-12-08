# PowerShell script-block analysis

[Home](../README.md)

Event 4104 contains script block text where logging is enabled; it may record fragments, administrative commands or strings quoted by another script. Avoid exporting raw script text.

```spl
index=* (source="*Microsoft-Windows-PowerShell/Operational*" (EventCode=4104))
| stats count as Fragments values(MessageNumber) as Parts values(MessageTotal) as Expected by host ScriptBlockId
| sort 0 - Fragments
```

A script-block record does not prove its action succeeded. Inspect the underlying fragments and independent process or result evidence. Do not assume the same script-block identifier means a single invocation.
