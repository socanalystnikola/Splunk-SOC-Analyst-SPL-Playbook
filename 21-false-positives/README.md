# False positives and analyst confidence

[Repository home](../README.md) · [Beginner roadmap](../START-HERE.md)

**Level:** Intermediate

A matching event can be legitimate, malicious, or ambiguous. A useful rule distinguishes a candidate from a verified outcome. Never exclude an executable, IP or account only because it looks familiar.

| Candidate signal | Legitimate possibility | Validation step |
|---|---|---|
| PowerShell process | Maintenance script | Verify parent, script purpose and authorization |
| New service | Software deployment | Verify publisher, path, account and change ticket |
| Multiple logon failures | User error or application misconfiguration | Compare accounts, source, failure reason and subsequent success |
| DNS / HTTPS connections | Update client or browser | Verify process, destination context and network evidence |
| File creation burst | Archive extraction / backup | Compare paths and operations; independently verify encryption |
| Log clear | Authorized maintenance | Verify channel, actor and approved change |
| WMI discovery | Inventory agent | Inspect command and process context |

### Separate outcome and confidence

- **Observed:** a selected event exists.
- **Corroborated:** independent records support a specific action or outcome.
- **Benign / authorized:** independently confirmed expected activity.
- **Suspicious / unresolved:** contextual anomalies remain.
- **Insufficient evidence:** missing or ambiguous telemetry prevents a conclusion.

Use a known legitimate baseline as a comparison, not as proof of innocence. Keep the original rule scope and record why a candidate was closed or escalated.

All 39 [technique lessons](../16-attack-search-map/README.md) have specific false-positive examples and investigative pivots.
