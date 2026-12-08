# Start here — beginner roadmap

[Repository home](README.md)

**Level:** Beginner · No previous SPL experience required.

This handbook teaches a repeatable, evidence-driven SOC workflow. You do not need to deploy a new environment or execute offensive simulations. An authorized Splunk search account or a training instance with the supplied synthetic lookup is sufficient.

![Learning roadmap](assets/learning-roadmap.svg)

| Level | Read / practice | Completion checkpoint |
|---|---|---|
| 1 · Fundamentals | [01](01-getting-started/README.md), [02](02-telemetry/README.md) | Explain index, source, sourcetype and time picker. |
| 2 · SPL essentials | [03](03-spl-basics/README.md), [04](04-fields-and-time/README.md), [19](19-cheat-sheet/README.md) | Filter, display and group events. |
| 3 · Windows events | [06](06-event-catalog/README.md), [07](07-process-analysis/README.md)–[12](12-powershell-analysis/README.md) | Identify the provider and explain at least one event per data family. |
| 4 · Detection and correlation | [13](13-correlation-and-quality/README.md), [21](21-false-positives/README.md), [22](22-troubleshooting/README.md) | Validate a correlation key and explain a missing result. |
| 5 · ATT&CK | [16](16-attack-search-map/README.md) | Choose a technique, explain its SPL and state its evidence limits. |
| 6 · SOC investigation | [20](20-alert-triage/README.md), [18](18-practice/README.md), [24](24-investigation-scenarios/README.md) | Complete one scenario and write a defensible conclusion. |
| 7 · Reporting | [14](14-visualizations-alerts/README.md), [25](25-dashboard-workbook/README.md), [27](27-knowledge-check/README.md) | Build a trend panel and pass the knowledge check. |

**First search:** in Search & Reporting, select a short time window, use an authorized index and inspect the result. The broad discovery example is not a recommended production search. If you are practicing without endpoint telemetry, start with the [synthetic data](18-practice/README.md).

**Choose your track:** Beginner (01–06, 18–19); Intermediate (07–13, 16, 20–24); Advanced concepts (14, 25; optional, no production changes required).

[Glossary](26-glossary/README.md) · [Troubleshooting](22-troubleshooting/README.md)
