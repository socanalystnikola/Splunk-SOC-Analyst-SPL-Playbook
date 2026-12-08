# SPL quick-reference dictionary

[Home](../README.md)

Each pipeline fragment follows a base search unless it is a generating command such as `inputlookup`. Aggregation functions belong inside `stats` or related commands.

| Command | Purpose | Example |
|---|---|---|
| `search` | Filter matching records | `search EventCode=4625` |
| `table` | Select and order columns | `table _time host EventCode` |
| `fields` | Keep or remove fields | `fields - _raw` |
| `head` | Return first N results | `head 20` |
| `sort` | Order records; 0 means no default row cap | `sort 0 - _time` |
| `stats` | Aggregate groups | `stats count by host` |
| `count` | Count rows or non-null values inside stats | `stats count as Records` |
| `dc` | Distinct count inside stats | `stats dc(TargetUserName) by host` |
| `values` | Distinct values inside stats | `stats values(EventCode) by host` |
| `eval` | Create computed fields | `eval event_id=coalesce(EventCode,EventID)` |
| `coalesce` | First non-null argument | `eval src=coalesce(IpAddress,SourceIp)` |
| `where` | Filter evaluated expressions | `where Failures>=3` |
| `bin` | Bucket numeric or time values | `bin _time span=5m` |
| `timechart` | Aggregate by time | `timechart span=1h count` |
| `dedup` | Keep first record per combination | `dedup host ProcessGuid` |
| `rename` | Change field name | `rename EventCode AS EventID` |
| `rex` | Extract with named regex group | `rex field=Image "(?<Executable>[^\\]+)$"` |
| `regex` | Filter by regex | `regex Image="(?i)powershell[.]exe$"` |
| `fieldsummary` | Summarize field presence and cardinality | `fieldsummary` |
| `fillnull` | Replace null field values | `fillnull value="UNKNOWN" TargetUserName` |
| `eventstats` | Add group statistic to original rows | `eventstats count as HostRecords by host` |
| `streamstats` | Calculate running statistics in current order | `streamstats count as RunningCount` |
| `lookup` | Enrich from authorized lookup | `lookup approved_hosts host OUTPUT owner` |
| `inputlookup` | Read a lookup table | `inputlookup synthetic-events.csv` |
| `convert` | Convert display fields | `convert ctime(First)` |
| `spath` | Extract structured data | `spath` |

For exact syntax consult the official [Splunk SPL search reference](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference).
