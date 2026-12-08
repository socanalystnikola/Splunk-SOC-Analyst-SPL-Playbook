# Practical SOC investigation scenarios

[Repository home](../README.md) · [Beginner roadmap](../START-HERE.md)

**Level:** Intermediate · All scenarios use the same [synthetic dataset](../18-practice/synthetic-events.csv).

First complete the [lookup setup and four exercises](../18-practice/README.md). These are analyst exercises, not reproduced attack executions.

## Scenario A — authentication

**Question:** Which source has failures across multiple accounts? Does the fixture prove spraying?

```spl
| inputlookup synthetic-events.csv
| search provider=Security EventCode=4625
| stats count as Failures dc(TargetUserName) as Accounts by IpAddress
| sort - Failures
```

**Expected:** 192.0.2.10: 3 failures / 3 accounts; 192.0.2.20: 1 failure / 1 account. No password values are recorded. Candidate pattern only.

## Scenario B — process correlation

**Question:** What event types share one process identity?

```spl
| inputlookup synthetic-events.csv
| search provider=Sysmon
| sort 0 timestamp
| table timestamp host EventCode Image ProcessGuid DestinationPort TargetFilename
```

**Expected:** process creation 1 at 09:04:00 UTC, network 3 at 09:04:01, file creation 11 at 09:04:03. Same synthetic GUID. Evidence supports a timeline, not proof that the network connection caused the file creation.

## Scenario C — account lifecycle

**Question:** Which changes are associated with one target SID?

```spl
| inputlookup synthetic-events.csv
| search provider=Security (EventCode=4720 OR EventCode=4724 OR EventCode=4725 OR EventCode=4726)
| sort 0 timestamp
| table timestamp TargetUserName TargetSid EventCode
```

**Expected:** four records for DEMO-SID-01, in order 4720, 4724, 4725, 4726. The fixture does not include audit keywords: verify outcome independently before calling a reset successful.

## Scenario D — data gap

**Question:** Can the fixture establish DNS activity?

```spl
| inputlookup synthetic-events.csv
| search provider=Sysmon EventCode=22
```

**Expected:** 0 rows. The fixture has no DNS rows; it cannot establish whether DNS activity happened elsewhere.

For each scenario write an observation, limitation, confidence and next step before comparing the expected results.
