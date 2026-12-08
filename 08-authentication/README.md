# Authentication and privileged sessions

[Home](../README.md)

| LogonType | Common meaning |
|---:|---|
| 2 | Interactive |
| 3 | Network |
| 4 | Batch |
| 5 | Service |
| 7 | Unlock |
| 9 | New credentials |
| 10 | Remote interactive |
| 11 | Cached interactive |

```spl
index=* ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") (EventCode=4624 OR EventCode=4625))
| stats count as Records by EventCode LogonType TargetUserName
| sort 0 - Records
```

A failed logon with substatus `0xc0000064` indicates an unknown user; `0xc000006a` indicates an incorrect password. Neither exposes the attempted password. Correlate privileged logon events with 4624 by host and logon ID in a bounded boot window. See [password spray patterns](../16-attack-search-map/T1110.003/README.md).

## Interpreting an anonymized observed result

One reviewed result set contained 1,737 authentication records: 1,736 successes and one failure, including 1,727 service logons under the built-in system identity. This distribution illustrates why filtering by logon type and actor matters. A large service-logon count is not evidence of brute force. These are supplied aggregate counts, not a new search run.

| Category | Records |
|---|---:|
| Successful | 1,736 |
| Failed | 1 |

![Anonymized event volume](../assets/authentication-volume.svg)
