# Common SPL mistakes and how to correct them

[Repository home](../README.md) · [Beginner roadmap](../START-HERE.md)

**Level:** Beginner

| Mistake | Better approach |
|---|---|
| Using EventCode alone | Constrain the provider/channel; the same ID may mean different things elsewhere. |
| Searching all indexes for days | Confirm the index and narrow the time range. |
| Omitting parentheses in OR expressions | Group alternate conditions explicitly. |
| Counting rows as users | Use dc(account) when the question is distinct accounts; verify missing values. |
| Filtering by a field after stats removed it | Filter before stats or retain the required field in aggregation. |
| Treating values() as a timeline | Sort event rows by _time; values returns distinct values. |
| Joining on PID alone | Use host + process GUID where available; PID can be reused. |
| Joining logon IDs without host/time scope | Correlate within a host and appropriate session/boot window. |
| Treating a filename, command or port as proof | Corroborate the actual operation and outcome. |
| Ignoring duplicates | Check event identity and collection route before deduplicating. |
| Assuming a five-minute bucket is a sliding window | Fixed bucket boundaries can split a burst. |
| Assuming no results means no attack | Validate data health first. |

### Practice correction

Incorrect for counting unique users:
```spl
| inputlookup synthetic-events.csv
| search provider=Security EventCode=4625
| stats count as Users by IpAddress
```

Better:
```spl
| inputlookup synthetic-events.csv
| search provider=Security EventCode=4625
| stats count as Events dc(TargetUserName) as UniqueUsers by IpAddress
```

The first counts records under a misleading label. The second reports both measures.
