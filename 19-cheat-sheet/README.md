# SPL cheat sheet — quick desk reference

[Repository home](../README.md) · [Beginner roadmap](../START-HERE.md)

**Level:** Beginner

Use the time picker and a verified index before searching. Replace `index=YOUR_INDEX` with your real authorized index. The following fragments are small, composable building blocks.

| Need | Classic SPL example |
|---|---|
| Inspect recent data | `index=YOUR_INDEX earliest=-15m latest=now` |
| Filter event ID | `EventCode=4625` (also filter the verified Security channel) |
| Select columns | `table _time host EventCode` |
| Limit output | `head 20` |
| Count events | `stats count as Records` |
| Group by field | `stats count by host` |
| Count unique accounts | `stats dc(TargetUserName) as Accounts` |
| List distinct values | `stats values(EventCode) as Events` |
| Rename a field | `rename EventID AS EventCode` (only when safe) |
| Normalize fields | `eval src=coalesce(IpAddress,SourceIp)` |
| Filter computed values | `where Records>=3` |
| Group time | `bin _time span=5m` |
| Show timeline | `timechart span=5m count` |
| Inspect field availability | `fieldsummary` |
| Read practice lookup | `inputlookup synthetic-events.csv` |

Except for the initial search and generating commands such as inputlookup, place a pipe before a command. Use the [full dictionary](../15-command-reference/README.md) for definitions.

**Runnable example (synthetic lookup):**

```spl
| inputlookup synthetic-events.csv
| search provider=Security EventCode=4625
| stats count as FailedAttempts by TargetUserName
| sort - FailedAttempts
```

Expected: four accounts, one failure each. Counts are record counts, not unique incidents. A chart of equal values is valid; do not fabricate a high-risk pattern for presentation.
