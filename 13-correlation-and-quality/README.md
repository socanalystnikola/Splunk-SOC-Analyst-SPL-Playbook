# Correlation, deduplication and data quality

[Home](../README.md)

![Data correlation and quality checks](../assets/correlation-quality.svg)

Prefer stable keys appropriate to the data: Sysmon ProcessGuid, Windows account SID, logon ID within a boot window, task instance ID, script block ID and message number. Time alone rarely proves causation.

```spl
index=* EventCode=1 source="*Sysmon/Operational*"
| stats count as Copies values(source) as Sources by host ProcessGuid
| where Copies>1
```

Multiple records with the same process GUID may reveal duplicate ingestion. Check event record ID, channel, host and source before `dedup`; do not remove legitimate repeated activity. `stats` drops rows with missing group fields: quantify missing values first. `fillnull` has limitations if a field is absent from the entire result set.

```spl
index=*
| eval missing_event=if(isnull(coalesce(EventCode,EventID)),1,0)
| stats count as Total sum(missing_event) as MissingEventID by source
```

Bound search windows and use representative raw evidence privately to verify field mapping.
