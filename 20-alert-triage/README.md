# SOC alert triage — from signal to decision

[Repository home](../README.md) · [Beginner roadmap](../START-HERE.md)

![Seven-step alert triage workflow](../assets/alert-triage.svg)

**Level:** Intermediate

An alert is an observation produced by a rule. It is not automatically an incident.

| Step | SOC action | Evidence to capture |
|---|---|---|
| 1. Intake | Read rule, detection goal and time window | Rule name, alert time, severity |
| 2. Validate | Verify source, channel and field availability | Index, provider, event IDs |
| 3. Scope | Identify asset, account, origin and time | Host, SID, session or process GUID |
| 4. Pivot | Inspect raw relevant events in authorized workspace | Timeline, event identifiers, outcome codes |
| 5. Context | Compare with normal activity and approved changes | Baseline, ticket or owner confirmation |
| 6. Decide | Classify as corroborated, suspicious, benign, or insufficient evidence | Reason, confidence and limitations |
| 7. Handoff | Document or escalate according to local policy | Evidence links and recommended next action |

### Example: multiple failed logons

```spl
| inputlookup synthetic-events.csv
| search provider=Security EventCode=4625
| stats count as Failures dc(TargetUserName) as Accounts by IpAddress
| sort - Failures
```

The expected synthetic data has two source groups: three failures / three accounts from one documentation address; one failure / one account from the other. This demonstrates a candidate pattern, not proof that one password was attempted.

Pivot to the corresponding successful logons and check timestamp, account, source, and authorization. Do not assume that a successful login after a failure belongs to a particular attack.
 
### Example analyst handoff (synthetic only)

- Finding: three failures targeting three accounts from one source within 20 seconds.
- Evidence: three synthetic 4625 rows; no successful logon for those accounts in the fixture.
- Confidence: high for the observed failures; insufficient for attribution or attack confirmation.
- Next action: inspect source ownership, audit outcome and wider time range; escalate per policy if independently corroborated.

[False-positive analysis](../21-false-positives/README.md) · [Practice scenarios](../24-investigation-scenarios/README.md)
