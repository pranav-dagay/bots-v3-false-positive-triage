# SOC Investigation: Anomalous Internal Host Behaviour — False Positive Triage
### Splunk BOTS v3 Dataset | Pranav Dagay

---

## Overview

| Field | Details |
|---|---|
| **Dataset** | Splunk Boss of the SOC (BOTS) v3 |
| **Analyst** | Pranav Dagay |
| **Investigation Type** | False Positive Triage |
| **Tools Used** | Splunk Enterprise, SPL |
| **Sourcetypes** | `stream:http`, `stream:dns`, `WinEventLog:Security` |
| **Host Under Investigation** | `172.16.197.137` / `PCERF-L` |
| **Incident Date** | 2018-08-20 |
| **Severity** | Low |
| **Disposition** | False Positive — No Escalation Required |

---

During routine monitoring of HTTP traffic in the BOTS v3 environment, multiple external destination IPs were identified receiving anomalous 404 responses for sensitive file paths including `/admin/` and `/store/catalog/payment` endpoints. Initial hypothesis was that an internal host may be probing external servers for accessible resources.

---

## Investigation Steps

**Step 1 — Identify top HTTP source IPs**
```spl
index=botsv3 earliest=0 sourcetype=stream:http
| stats count by src_ip
| sort -count
| head 10
```
Queried all HTTP traffic grouped by source IP. Found `172.16.197.137` communicating with 89 unique external destinations — abnormal for a standard workstation.

---

**Step 2 — Profile the suspicious host**
```spl
index=botsv3 earliest=0 sourcetype=stream:http src_ip=172.16.197.137
| table _time, src_ip, dest_ip, uri_path, status
| sort _time
```
URI paths contained heavily encoded strings (`%2B`, `%3D`, `%2F`) and HTTP 206 responses indicating chunked file downloads from `/filestreamingservice/files/`. The host was found to be the only internal machine communicating with external IP `96.16.98.79`.

---

**Step 3 — Identify unique external destinations**
```spl
index=botsv3 earliest=0 sourcetype=stream:http src_ip=172.16.197.137
| stats count by dest_ip
| sort -count
```
Confirmed 89 unique external destination IPs. A normal corporate workstation would communicate with 5-10 external IPs regularly. This volume was a significant red flag.

---

**Step 4 — Investigate chunked file downloads**
```spl
index=botsv3 earliest=0 sourcetype=stream:http src_ip=172.16.197.137 dest_ip=96.16.98.79
| table _time, uri_path, status
| sort _time
```
Found 73 HTTP 206 partial content responses to `/filestreamingservice/files/` with repeating file GUIDs — consistent with chunked file transfer activity.

---

**Step 5 — Extract DNS queries from host**
```spl
index=botsv3 earliest=0 sourcetype=stream:dns src_ip=172.16.197.137
| mvexpand query{}
| rename query{} as domain
| stats count by domain, reply_code
| sort -count
| head 20
```
DNS queries resolved to legitimate Microsoft service domains including `outlook.office365.com`, `login.microsoftonline.com`, `frothly-my.sharepoint.com`, and `odc.officeapps.live.com`.

---

**Step 6 — Review endpoint process creation logs**
```spl
index=botsv3 earliest=0 sourcetype=WinEventLog:Security host=PCERF-L EventCode=4688
| search NOT New_Process_Name="C:\\Windows\\System32\\*"
| search NOT New_Process_Name="C:\\Windows\\SysWOW64\\*"
| table _time, Account_Name, New_Process_Name, Process_Command_Line
| sort _time
```
Process creation logs on host `PCERF-L` showed only legitimate software — Google Chrome, Microsoft Office 365, Symantec Endpoint Protection, Cisco AnyConnect VPN, and OneDrive. No suspicious or unknown executables were identified.

---

## Pivot Points

Initial DNS queries returned empty results due to the `query` field being stored as a multi-value field in `stream:dns`, requiring `mvexpand query{}` to extract domain names. Once resolved, DNS evidence showed the host was communicating with legitimate external Microsoft service domains — shifting the hypothesis from suspicious outbound activity to legitimate corporate application traffic.

The investigation pivoted from HTTP-only analysis to a cross-sourcetype approach combining `stream:http`, `stream:dns`, and `WinEventLog:Security` to build a complete picture of the host's behaviour.

---

## Conclusion & Disposition

**Verdict: FALSE POSITIVE — Closed, No Escalation Required**

As the investigation led to examining DNS traffic from `172.16.197.137`, it became clear that this host was performing routine corporate application activity. DNS evidence confirmed the machine was resolving legitimate Microsoft service domains, and process creation logs (Event ID 4688) on host `PCERF-L` showed only legitimate software operations.

The 89 external destination IPs and heavily encoded URI paths were consistent with **Office 365 and Chrome telemetry traffic**, which naturally contacts many endpoints with encoded parameters as part of normal operation. No malicious indicators were identified across HTTP, DNS, or endpoint telemetry.

---

## Analyst Notes

Looking at HTTP traffic in isolation made the situation appear highly suspicious — 89 external destinations, encoded URIs, and chunked file downloads are all individually associated with malicious behaviour. However, cross-referencing with DNS traffic and endpoint process logs revealed legitimate corporate application behaviour, demonstrating that **no single sourcetype should be used in isolation to draw conclusions.**

In future investigations involving anomalous outbound HTTP traffic, DNS correlation and endpoint process review should be included as standard steps before escalating. The combination of `stream:http` + `stream:dns` + `WinEventLog:Security` provides a complete picture that HTTP alone cannot.

---

## Key SPL Techniques Demonstrated

| Technique | Purpose |
|---|---|
| `stats count by src_ip \| sort -count` | Identify top talkers |
| `mvexpand query{}` | Expand multi-value DNS fields |
| `bucket _time span=1h \| stats count by _time` | Timeline analysis |
| `search NOT New_Process_Name="C:\\Windows\\*"` | Filter known-good processes |
| `stats count by dest_ip` | Map external communication scope |
| Cross-sourcetype pivoting | Correlate HTTP + DNS + endpoint data |

---

## Tools & Environment

- **Splunk Enterprise 10.2.1** (local install)
- **Dataset:** Splunk BOTS v3 (~2.08M events, 107 sourcetypes)
- **Sourcetypes Used:** `stream:http`, `stream:dns`, `WinEventLog:Security`
- **Investigation Duration:** ~60 minutes

---

*Part of my SOC portfolio — [github.com/pranav-dagay](https://github.com/pranav-dagay)*
