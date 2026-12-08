# Network, DNS and remote access

[Home](../README.md)

Process-associated connection records show endpoint metadata. DNS query records show lookup attempts, not successful transfers.

```spl
index=* (source="*Microsoft-Windows-Sysmon/Operational*" (EventCode=3 OR EventCode=22))
| stats values(DestinationPort) as Ports values(QueryName) as DNS values(DestinationIp) as Destinations values(EventCode) as Events by host ProcessGuid Image
```

Correlate with firewall, proxy or network sensor evidence. Do not infer TLS from port 443 or lateral movement from SMB access alone. Use separate [RDP](../16-attack-search-map/T1021.001/README.md) and [SMB](../16-attack-search-map/T1021.002/README.md) lessons.

## Interpreting an anonymized observed result

A reviewed connection search returned 44 indexed records: 22 on port 22, 15 on 443, 3 on 9997 and 4 across other ports. Counts may include duplicates. This illustrates why port filtering is useful for triage but cannot establish protocol contents or C2. No destination identities are published.

![Anonymized event volume](../assets/network-volume.svg)
