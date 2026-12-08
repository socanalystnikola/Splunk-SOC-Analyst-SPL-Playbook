# SOC dashboards — panel workbook

[Repository home](../README.md) · [Beginner roadmap](../START-HERE.md)

**Level:** Intermediate / optional advanced 

Use a dashboard for trends and triage, not as a replacement for investigation. These panels use only the supplied lookup. No saved alert or dashboard is installed automatically.

![Synthetic dashboard panel illustration](../assets/dashboard-practice.svg)

**Panel 1: authentication result counts — column chart**

```spl
| inputlookup synthetic-events.csv
| search provider=Security (EventCode=4624 OR EventCode=4625)
| eval Outcome=if(EventCode=4624,"Success","Failure")
| stats count as Records by Outcome
```

Expected: Success 1, Failure 4.

**Panel 2: failures by source — bar chart**

```spl
| inputlookup synthetic-events.csv
| search provider=Security EventCode=4625
| stats count as Failures by IpAddress
| sort - Failures
```

Expected: 3 and 1 across the two documentation addresses.

![Synthetic timeline counts](../assets/practice-timeline.svg)

**Panel 3: timeline — line chart**

```spl
| inputlookup synthetic-events.csv
| eval _time=strptime(timestamp,"%Y-%m-%dT%H:%M:%S%z")
| timechart span=5m count as Records
```

Expected nonempty buckets: 09:00 UTC = 8, 09:05 UTC = 4. Depending on settings, additional empty bins can appear.

**Build the panels:** run each query in Search & Reporting, review Statistics, choose the specified visualization, and save the result to a new authorized personal dashboard. In a current dashboard editor, add a chart with the query as data source. Exact UI varies by Splunk version. Set the dashboard timezone and time scope deliberately; lookup searches use the fixture timestamps rather than automatically applying a production time picker.

**Production adaptation:** replace inputlookup with a scoped index + verified provider filter, confirm the required fields and baseline, and apply access controls. These examples are dashboard building blocks, not deployed monitoring rules.

[Splunk documentation](https://help.splunk.com/) · [Practice exercises](../18-practice/README.md)
