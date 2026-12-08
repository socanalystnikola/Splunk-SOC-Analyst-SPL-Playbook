# Practice on synthetic data

[Home](../README.md)

The included [synthetic CSV](synthetic-events.csv) contains 12 fabricated records and no real user or network data. The addresses are documentation examples. Upload it as a lookup in an authorized Splunk environment, retaining the filename `synthetic-events.csv`. The following searches operate only on that lookup. Expected results are computed from the CSV; they are not screenshots of a real Splunk execution.

## Lookup setup — first run

1. Open Splunk Search & Reporting in an authorized training instance.
2. Go to Settings → Lookups → Lookup table files. Add a new file in a permitted app context.
3. Upload the included CSV and use `synthetic-events.csv` as the destination filename. Keep permissions private unless sharing is permitted.
4. Return to the same app and run:

```spl
| inputlookup synthetic-events.csv
| stats count as Records
```

Expected: 12 rows counted. If zero or error, verify filename, app context, permissions and upload status. Lookup queries do not need actual Windows event ingestion. UI labels may differ by version.

## Exercise 1 — event inventory

```spl
| inputlookup synthetic-events.csv
| stats count as Records by provider EventCode
| sort 0 provider EventCode
```

Expected: 9 grouped rows; 4625 has four events; all other groups have one.

## Exercise 2 — authentication pattern

```spl
| inputlookup synthetic-events.csv
| where provider="Security" AND EventCode=4625
| eval _time=strptime(timestamp,"%Y-%m-%dT%H:%M:%S%z")
| bin _time span=5m
| stats count as Failures dc(TargetUserName) as UniqueUsers by _time host IpAddress
| where UniqueUsers>=3
```

Expected: one candidate group with 3 failures across 3 distinct demo users. The other source has one failure and is excluded.

The graphic shows the exact query and the expected result. Time is displayed in UTC for this example.

![Expected query output](../assets/practice-result.svg)

## Exercise 3 — process pivot

```spl
| inputlookup synthetic-events.csv
| where provider="Sysmon"
| stats values(EventCode) as Events values(TargetFilename) as Files values(DestinationPort) as Ports by host ProcessGuid
```

Expected: one process group containing events 1, 3 and 11, one file and port 443. This does not establish download causation.

## Exercise 4 — account lifecycle

```spl
| inputlookup synthetic-events.csv
| where provider="Security" AND isnotnull(TargetSid) AND TargetSid!=""
| stats values(EventCode) as Actions count as Records by host TargetSid
```

Expected: one synthetic SID with four actions: 4720, 4724, 4725 and 4726. Check the action and audit outcome in real data.

[Download the queries](exercise-01.spl) · [Query 2](exercise-02.spl) · [Query 3](exercise-03.spl) · [Query 4](exercise-04.spl)
