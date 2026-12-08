# Fields, timestamps and normalization

[Home](../README.md)

Field names depend on extraction. Compare `EventCode` and `EventID`, and distinguish `SourceIp`, `IpAddress` and `SourceIP`.

```spl
index=*
| head 100
| fieldsummary
| table field count distinct_count
```

```spl
index=*
| eval event_id=coalesce(EventCode,EventID)
| eval src=coalesce(SourceIp,SourceIP,IpAddress)
| eval lag_seconds=_indextime-_time
| table _time host source event_id src lag_seconds
```

`coalesce` selects the first non-null value; a dash is not null. Normalize placeholder values explicitly. `_time` may be displayed in a user-selected timezone; source timestamps may be UTC. Compare timestamps after timezone conversion, not as strings. Do not mix event identities across channels.
