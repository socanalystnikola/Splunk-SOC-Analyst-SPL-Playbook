# SOC investigation workflow

[Home](../README.md)

![SOC investigation decision flow](../assets/investigation-flow.svg)

Use a bounded search, inspect representative raw records privately, check duplicates, and compare normal activity. A matching command line is evidence of process execution or script logging, not necessarily a completed action. Missing events can mean no activity, missing audit policy, filtering, retention or delayed forwarding. Use the lowest defensible conclusion: observed activity, candidate pattern, corroborated outcome, or insufficient telemetry.
