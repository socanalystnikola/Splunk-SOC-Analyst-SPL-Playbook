# Splunk troubleshooting — no results or missing fields

[Repository home](../README.md) · [Beginner roadmap](../START-HERE.md)

![Search troubleshooting workflow](../assets/search-troubleshooting.svg)

**Level:** Beginner

Follow the steps in order. Do not change detection thresholds or enable collection blindly.

1. Set a short time window covering a known event; check timezone and event timestamps.
2. Verify the index is visible to your search role.
3. Discover available source labels and sourcetypes.
4. Verify the provider/channel before using an Event ID.
5. Check raw event structure and required fields.
6. Review endpoint audit/Sysmon coverage and ingestion health through authorized administrators.
7. Only then adapt the search.

### Step 1 — overview (replace the placeholder)

```spl
index=YOUR_INDEX earliest=-24h latest=now
| stats count as Records latest(_time) as LastEvent by source sourcetype
| convert ctime(LastEvent)
| sort - Records
```

### Step 2 — inspect field extraction

```spl
index=YOUR_INDEX earliest=-15m latest=now
| head 100
| fieldsummary
```

### Step 3 — compare ID field names

```spl
index=YOUR_INDEX earliest=-15m latest=now
| eval NormalizedId=coalesce(EventCode,EventID)
| stats count by source NormalizedId
```

Rows with missing group fields can disappear from a stats-by result. Inspect raw rows before concluding a field is absent.

| Symptom | Likely next check |
|---|---|
| No results at all | Time picker, permissions, ingestion and correct index |
| Records but no EventCode | Field extraction, alternate field name |
| Event ID exists but no matching provider | Source/channel value or collection scope |
| Expected event absent on endpoint | Audit policy, Sysmon filters, retention and OS support |
| Duplicate rows | Ingestion route, host, event record identity and channel |
| Timestamp mismatch | UTC versus display timezone, parsing and clock offset |

Zero hits are a search outcome, not a statement that an activity never happened.
