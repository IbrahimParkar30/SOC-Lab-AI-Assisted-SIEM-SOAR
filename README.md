# SOC Lab – AI-Assisted SIEM & SOAR Automation

**Splunk Enterprise · Sysmon · n8n · JavaScript · VirusTotal · AbuseIPDB · OpenRouter**

I built this lab to investigate Windows alerts from the first event through the analyst’s final decision. Splunk stores the evidence and case history. An n8n workflow checks for duplicates, enriches indicators, runs targeted searches and produces a PDF incident report.

**30 workflow nodes · 2 authenticated webhooks · 4 search templates · 6 AI analysis stages**

[Investigation example](#case-study) · [Architecture](#architecture) · [Risk scoring](#risk-scoring) · [Installation guide](SETUP.md) · [Run the demo](SETUP.md#run-the-demo)

## Case study

**SOC-946 · PowerShell execution · Analyst verdict — False positive**

A synthetic PowerShell alert arrived with **Medium** severity. The supplied command was `Write-Output SOC-Lab-Test`. The workflow found no matching suspicious flags, and the alert contained no eligible indicators for reputation checks. The evidence searches returned no matching rows.

| Stage | Observed result for `SOC-946` |
| --- | --- |
| Input | PowerShell process creation, event ID 1 |
| Rule-based assessment | 20/100, Low |
| AI triage | Inconclusive, low confidence |
| Analyst handoff | Four-page incident report and a searchable Splunk case |
| Analyst decision | `false_positive` after confirming the authorized lab test |
| Delivery | Splunk retrieved the initial incident and accepted the review event through HEC |

The analyst knew why the command ran. The AI received a reduced set of fields and lacked that context. An empty search and skipped reputation checks could not establish that the activity was benign.

The original assessment and the analyst’s verdict share one incident ID. The dashboard displays the latest state, while the underlying events preserve the decision history. [View the case history query](SETUP.md#verify-the-review).

## Architecture

The n8n workflow contains **30 functional nodes and one setup note**. Two authenticated webhooks start independent executions. Splunk stores the incident history, so the lab needs no separate case database.

```mermaid
flowchart TD
    W["Windows and Sysmon"] --> S["Splunk telemetry index"]
    S -. "Configured alert forwarder" .-> A["Alert webhook"]
    T["Synthetic test payload"] --> A
    A --> N["Normalize and check history"]
    N --> D{"Duplicate found?"}
    D -->|Yes| X["Stop"]
    D -->|No| I["Enrich eligible indicators"]
    I --> R["Score risk and plan investigation"]
    R --> Q["Run up to two SPL searches"]
    S -. "Host evidence" .-> Q
    Q --> F["Reassess risk and summarize evidence"]
    F --> P["Generate PDF"]
    P --> H["Splunk HTTP Event Collector"]
    H --> C["Incident index"]
    C --> B["Splunk dashboard"]
    B -. "Human decision" .-> V["Review webhook"]
    V --> L["Validate verdict and find incident"]
    L --> H
```

The dotted review path represents a person submitting a separate request. The dashboard displays case status. The demo uses PowerShell to submit the verdict.

### What each component does

| Component | Responsibility |
| --- | --- |
| Windows and Sysmon | Capture endpoint activity such as process creation. Windows Security logs supply authentication events when collected. |
| Splunk Enterprise | Search telemetry and case history through the REST API, ingest events through HEC and display incident status. |
| n8n and JavaScript | Validate input, normalize fields, route lookups, calculate scores, build SPL and generate PDF files. |
| AbuseIPDB | Check the first eligible public IPv4 address identified in the alert. |
| VirusTotal | Check SHA-256 reputation. Domain and URL lookups are disabled by default. |
| OpenRouter | Provide advisory analysis through six AI stages using `openrouter/free`. |
| Kali Linux VM | Optional source of controlled lab activity on an isolated VirtualBox network. The PowerShell demo runs without it. |

### How the investigation works

1. **Normalize and deduplicate.** Accept a flat JSON object or a Splunk-style `result` object. Build a fingerprint from event fields, then search the previous seven days for matching fingerprints and related cases on the same host. A matching fingerprint stops the alert branch.
2. **Enrich and score.** Run applicable lookups and calculate a preliminary score. Preserve the distinction between a skipped lookup, an unavailable service and a completed lookup.
3. **Triage and plan.** AI Alert Triage and AI Threat Intelligence summarize the available context. AI Investigation Planner suggests an approved search template. JavaScript validates the selection and supplies a fallback.
4. **Collect evidence.** Run an initial search and, when warranted, a different follow-up. JavaScript builds the SPL from templates and validated host and index values. The model cannot submit arbitrary SPL through this path.
5. **Reassess and report.** Apply the evidence adjustment, then request candidate MITRE ATT&CK mappings, response recommendations and a report. Generate a PDF and send the structured incident to Splunk.
6. **Review.** Validate the analyst's incident ID, verdict and notes. Look up the case over the previous 30 days and append a review event under the same ID.

The workflow recommends actions. It does not isolate endpoints, disable accounts or block addresses.

## Splunk dashboard

The [dashboard](SOC-Dashboard.xml) groups records by incident ID so a review does not count as a second incident. It shows severity distribution, analyst review status, recent activity and investigation outcomes. The incident table puts the highest scores first and displays the AI classification beside the analyst verdict.

## Risk scoring

The score is a lab heuristic capped at 100. It is not a probability of compromise.

| Signal | Points |
| --- | --- |
| Initial severity | Low 10, Medium 20, High 35, Critical 50. Missing or unknown defaults to 20. |
| Recognized suspicious command-line flag | +25 once |
| AbuseIPDB confidence score | +15 for 50–89 or +25 for 90–100 |
| VirusTotal malicious detections | +7 per detection using the highest count across eligible indicators, capped at +35 |
| At least 10 failed logons in a completed evidence round | +15 once, using the largest returned round total |

**Severity bands** are Low (0–24), Medium (25–49), High (50–74) and Critical (75–100).

For example, a medium alert starts at 20. A matching command-line flag brings it to 45. Ten observed failed logons bring it to 60, which is High. Missing lookups do not subtract points. Host-level failures may involve other users and require investigation.

### Evidence search limits

| Approved template | Scope |
| --- | --- |
| Overview | Counts by minute and event code |
| Process | Event IDs 1 and 4688, grouped by process and parent |
| Authentication | Event IDs 4624 and 4625, grouped by logon type |
| Network | Event IDs 3 and 22, grouped by connection or DNS activity and destination port |

Each search covers up to 30 minutes before and five minutes after the alert, bounded by the current time. It returns at most 20 aggregated rows. The workflow may therefore miss activity outside the window or below the top 20 groups. An empty result can also indicate a host mismatch, missing field extraction or an uncollected channel.

## Validation

| Check | Result |
| --- | --- |
| PowerShell lab exercise | Both authenticated webhook paths accepted synthetic input. Splunk returned the original incident and HEC accepted the analyst review. |
| Offline workflow tests | Duplicate handling, score adjustment, MITRE output filtering, PDF generation, verdict validation and HEC response handling passed with simulated service responses. |
| Scope | The recorded exercise used direct webhook input. It did not measure live forwarding from Kali Linux, external reputation coverage or detection accuracy. |

## Repository files

| File | Purpose |
| --- | --- |
| [SOC-Lab.json](SOC-Lab.json) | Importable n8n workflow with credential bindings and pinned data removed |
| [SOC-Dashboard.xml](SOC-Dashboard.xml) | Splunk Classic dashboard for incident monitoring and review |
| [SETUP.md](SETUP.md) | Installation, credential mapping, SPL queries and troubleshooting |
| [Test-SocLab.ps1](Test-SocLab.ps1) | PowerShell client for alert submission and analyst review |
| [test.cjs](test.cjs) | Offline regression tests using simulated service responses |

Run `node test.cjs` from the repository root with Node.js 20 or newer. The tests run locally without API keys. For a demonstration with Splunk and n8n, follow the [installation guide](SETUP.md).

## Author

**Ibrahim Parvez Parkar** · [GitHub](https://github.com/IbrahimParkar30) · [LinkedIn](https://www.linkedin.com/in/ibrahim-parkar-39aa86218)

Independent cybersecurity project focused on alert triage, evidence collection and analyst decision-making.
