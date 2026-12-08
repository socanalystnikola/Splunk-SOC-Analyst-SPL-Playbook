# Splunk for SOC Analysts

![Splunk for SOC Analysts](assets/cover.svg)

**SOC Analyst Nikola | SPL learning handbook | Windows security monitoring**

A practical, beginner-friendly reference for learning Splunk Search Processing Language, interpreting Windows security telemetry and investigating suspicious activity. The emphasis is on reading data, building useful searches and making defensible SOC conclusions.

All SPL in this handbook is read-only against indexed telemetry. `index=*` is a discovery example, not a production default. Replace it with your authorized index and select a bounded time range. Samples use classic SPL (not SPL2). Field names and source labels vary by ingestion method; confirm them first. Never publish raw logs or sensitive values.

## Start here

**New to Splunk?** Follow the [Beginner Roadmap](START-HERE.md) before opening technique searches.

[Quick SPL cheat sheet](19-cheat-sheet/README.md) · [Troubleshooting](22-troubleshooting/README.md) · [Glossary](26-glossary/README.md)

## Explore the visual guides

| Beginner guide | Investigation guide |
|---|---|
| [Telemetry flow](02-telemetry/README.md) | [SOC decision flow](05-investigation-workflow/README.md) |
| [SPL pipeline](03-spl-basics/README.md) | [Alert triage](20-alert-triage/README.md) |
| [Event catalog coverage](06-event-catalog/README.md) | [Technique telemetry map](16-attack-search-map/README.md) |
| [Search troubleshooting](22-troubleshooting/README.md) | [Dashboard workbook](25-dashboard-workbook/README.md) |

## Learning path

| Module | Topic |
|---:|---|
| 01 | [Splunk fundamentals](01-getting-started/README.md) |
| 02 | [Data sources and Windows telemetry](02-telemetry/README.md) |
| 03 | [SPL search language from zero](03-spl-basics/README.md) |
| 04 | [Fields, timestamps and normalization](04-fields-and-time/README.md) |
| 05 | [SOC investigation workflow](05-investigation-workflow/README.md) |
| 06 | [Windows Event ID reference](06-event-catalog/README.md) |
| 07 | [Process and parent-child analysis](07-process-analysis/README.md) |
| 08 | [Authentication and privileged sessions](08-authentication/README.md) |
| 09 | [Account and group monitoring](09-account-changes/README.md) |
| 10 | [Network, DNS and remote access](10-network-analysis/README.md) |
| 11 | [File, registry, service and task activity](11-file-registry-service/README.md) |
| 12 | [PowerShell script-block analysis](12-powershell-analysis/README.md) |
| 13 | [Correlation, deduplication and data quality](13-correlation-and-quality/README.md) |
| 14 | [Visualizations, reports and alerts](14-visualizations-alerts/README.md) |
| 15 | [SPL quick-reference dictionary](15-command-reference/README.md) |
| 16 | [MITRE ATT&CK — 39 SPL search lessons](16-attack-search-map/README.md) |
| 17 | [Official references and responsible use](17-publication-and-references/README.md) |
| 18 | [Practice on synthetic data](18-practice/README.md) |
| 19 | [SPL cheat sheet](19-cheat-sheet/README.md) |
| 20 | [SOC alert triage](20-alert-triage/README.md) |
| 21 | [False positives and confidence](21-false-positives/README.md) |
| 22 | [Splunk troubleshooting](22-troubleshooting/README.md) |
| 23 | [Common SPL mistakes](23-common-mistakes/README.md) |
| 24 | [Practical SOC investigation scenarios](24-investigation-scenarios/README.md) |
| 25 | [SOC dashboard workbook](25-dashboard-workbook/README.md) |
| 26 | [SOC and Splunk glossary](26-glossary/README.md) |
| 27 | [Knowledge check and answer key](27-knowledge-check/README.md) |

## What is inside

- 39 distinct ATT&CK technique search lessons with copyable SPL.
- 85 event lessons organized by provider, including Sysmon, Security, System, PowerShell and RDP.
- 26 SPL commands and functions, with examples.
- Four reproducible exercises, four investigation scenarios, a dashboard workbook and a 12-question knowledge check.

Each chapter is a separate linked folder or page. Start with modules 01–05, then use the event catalog and the technique map as your SOC reference.

## Important distinction

These searches identify candidates or context. They are not an assertion of compromise or an independently executed validation result. The exercise outputs are synthetic and reproducible from the supplied CSV. No real identity, network address or sensitive event payload is included.

## Resources

[Splunk official documentation](https://help.splunk.com/) · [MITRE ATT&CK](https://attack.mitre.org/) · [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## Content license

[CC BY 4.0 notice for original educational content](LICENSE.md) · No third-party affiliation or endorsement.
