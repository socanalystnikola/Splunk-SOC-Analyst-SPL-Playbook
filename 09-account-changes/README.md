# Account and group monitoring

[Home](../README.md)

Monitor creation, disablement, deletion, password changes and membership changes. For lifecycle correlation use `TargetSid`; for group member events select `MemberSid` (TargetSid represents the group).

```spl
index=* ((source="WinEventLog:Security" OR source="XmlWinEventLog:Security" OR source="Security") (EventCode=4720 OR EventCode=4722 OR EventCode=4724 OR EventCode=4725 OR EventCode=4726 OR EventCode=4738 OR EventCode=4781))
| stats values(EventCode) as Actions values(TargetUserName) as Names min(_time) as First max(_time) as Last by host TargetSid
| eval Duration=Last-First
| convert ctime(First) ctime(Last)
```

Review the audit outcome for attempted operations. A delete event may be expected offboarding; a password reset may be routine support. See [4732](../06-event-catalog/security-4732.md) and [4733](../06-event-catalog/security-4733.md).
