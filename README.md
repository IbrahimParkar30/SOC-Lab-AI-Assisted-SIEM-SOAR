# SOC Lab – AI-Assisted SIEM & SOAR Automation

**Splunk Enterprise · Sysmon · n8n · JavaScript · VirusTotal · AbuseIPDB · OpenRouter**

A Windows security lab that turns an alert into an incident an analyst can investigate, review and track in Splunk. The workflow checks for duplicates, enriches indicators, searches the affected host and generates a PDF report. JavaScript calculates the risk score. The analyst records the final verdict.

[Case study](#case-study) · [Architecture](#architecture) · [Setup](#setup) · [Run the demo](#run-the-demo) · [Risk scoring](#risk-scoring) · [Troubleshooting](#troubleshooting)

## Case study

A synthetic PowerShell alert arrived with **Medium** severity. The supplied command was `Write-Output SOC-Lab-Test`. The workflow found no matching suspicious flags, and the alert contained no eligible indicators for reputation checks. The evidence searches returned no matching rows.

| Stage | Observed result for `SOC-946` |
| --- | --- |
| Input | PowerShell process creation, event ID 1 |
| Rule-based assessment | 20/100, Low |
| AI triage | Inconclusive, low confidence |
| Analyst handoff | Four-page PDF and a Splunk incident awaiting review |
| Analyst decision | `false_positive` after confirming the authorized lab test |
| Delivery | Splunk retrieved the initial incident and accepted the review event through HEC |

The analyst knew why the command ran. The AI received a reduced set of fields and lacked that context. An empty search and skipped reputation checks could not establish that the activity was benign.

The final check is to query the latest indexed event for the incident ID. The [verification query](#verify-the-review) below checks that the dashboard can display the analyst's decision.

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

## Setup

### 1. Prepare the lab

Use a Windows host with Splunk Enterprise, Sysmon, n8n and PowerShell. The example assumes that Splunk and n8n run on the same host. For containers or separate VMs, use a reachable address for each service.

| Service | Local lab address or port |
| --- | --- |
| Splunk Web | `http://127.0.0.1:8000` |
| n8n editor | `http://127.0.0.1:5678` |
| Splunk search API | `https://127.0.0.1:8089/services/search/v2/jobs/export` |
| Splunk HEC | `https://127.0.0.1:8088/services/collector/event` |

These are local examples. Use trusted certificates and matching hostnames for HTTPS. Keep management ports private.

### 2. Configure Splunk

1. Collect the `Microsoft-Windows-Sysmon/Operational` channel into the telemetry index, which defaults to `main`. Collect Windows Security logs if you want logon evidence.
2. Create the `soc_incidents` index for incident and review events.
3. Enable HTTP Event Collector (HEC) and create a token restricted to the incident index.
4. Create a separate REST credential for a user with permission to search the telemetry and incident indexes.
5. Check that the host and event fields are available. Adjust the index and search time range if necessary.

```spl
index=main earliest=-24h
| eval event_code=coalesce(EventCode, EventID)
| where event_code IN ("1","3","22","4688","4624","4625")
| stats count by host source event_code
| sort - count
```

Inspect the source channel as well as the event ID. Different Windows providers can use the same numeric ID. The workflow's evidence templates filter by host and event ID, so mixed indexes may need a source filter.

### 3. Import the workflow and bind credentials

Import a sanitized workflow JSON into n8n. Keep it unpublished while testing. Clear pinned data before executing so each node uses fresh input. Create **Header Auth** credentials and select the appropriate credential in every matching node.

| Used by | Header | Value format |
| --- | --- | --- |
| Splunk Alert Webhook | `X-SOC-Key` | Dedicated alert secret |
| Analyst Verdict Webhook | `X-SOC-Key` | Separate review secret |
| History, evidence, follow-up and review searches | `Authorization` | `Bearer <REST_TOKEN>` |
| Both Splunk publishing nodes | `Authorization` | `Splunk <HEC_TOKEN>` |
| VirusTotal IOC Lookup | `x-apikey` | VirusTotal API key |
| AbuseIPDB Lookup | `Key` | AbuseIPDB API key |
| All six AI requests | `Authorization` | `Bearer <OPENROUTER_KEY>` |

Include each authorization prefix exactly once. Keep values in the n8n credential store.

### 4. Check workflow settings

In **Normalize Alert**, review the configuration at the top of the JavaScript node.

| Setting | Lab default | Purpose |
| --- | --- | --- |
| `splunkIndex` | `main` | Host evidence |
| `incidentIndex` | `soc_incidents` | Incident history and initial publication |
| `splunkEnabled` | `true` | Enable host evidence searches |
| `vtEnabled`, `abuseEnabled` | `true` | Enable eligible reputation checks |
| `domainLookup`, `urlLookup` | `false` | Limit external disclosure |
| `aiModel` | `openrouter/free` | Intended model selection |

Some nodes contain literal URLs, model names, index names or source filters. Changing the configuration object alone will not update those values. Check all four search nodes, both publishing nodes, the six AI requests and the dashboard base search. Keep the same source value across searches and writes.

The local export allows untrusted certificates on Splunk requests. Configure certificate trust and turn off **Ignore SSL Issues** before using real telemetry.

### 5. Load the dashboard

Create a Splunk Classic dashboard, open its source editor and paste the dashboard XML. Check that the base search points to the incident index and matches the source and `soc:incident` sourcetype used by both publishing nodes.

The dashboard groups events by incident ID and displays the latest state within the selected time range. Panels cover incident totals, high and critical severity, pending reviews, severity distribution, investigation results, recent activity and a table ordered by risk.

## Run the demo

This test posts a synthetic event. It exercises the workflow independently of Windows log collection and automatic forwarding.

| Purpose | Test path | Published path |
| --- | --- | --- |
| New alert | `/webhook-test/soc-alert` | `/webhook/soc-alert` |
| Analyst review | `/webhook-test/soc-review` | `/webhook/soc-review` |

For each test request, start listening on the corresponding webhook in n8n immediately before sending it. Re-arm the listener for each retry. Use the following blocks in **one Windows PowerShell session**.

### Send a synthetic alert

The helper prompts for the key only after the complete block has loaded. At the prompt, enter only the relevant secret. The script sends the command line as text.

```powershell
$baseUrl = 'http://127.0.0.1:5678/webhook-test'

function Send-SocLabEvent {
    param(
        [ValidateSet('soc-alert','soc-review')]
        [string]$Route,
        [hashtable]$Payload
    )
    $key = Read-Host "Enter the $Route secret" -AsSecureString
    $credential = [System.Net.NetworkCredential]::new('', $key)
    $request = @{
        Uri = "$baseUrl/$Route"
        Method = 'Post'
        Headers = @{ 'X-SOC-Key' = $credential.Password }
        ContentType = 'application/json'
        Body = ($Payload | ConvertTo-Json -Depth 6 -Compress)
    }
    Invoke-RestMethod @request
}

$alert = @{
    search_name = 'SOC Lab PowerShell Test'
    host = $env:COMPUTERNAME
    user = 'lab-user'
    EventCode = '1'
    severity = 'medium'
    Image = 'powershell.exe'
    CommandLine = 'Write-Output SOC-Lab-Test'
    Time = (Get-Date).ToUniversalTime().ToString('o')
    mitre_id = 'T1059.001'
}
Send-SocLabEvent -Route 'soc-alert' -Payload $alert
```

A workflow-started response confirms receipt. Open the n8n execution and check **Check Splunk Delivery**. For the PDF, open **Generate Incident PDF → Binary → report** and download the file. The HEC event carries structured evidence. The PDF stays in the n8n execution and should be saved before execution data expires.

### Find the new incident

In Splunk Search, run the query below. Copy the incident ID from the matching row. Each new case uses `SOC-` followed by the n8n execution ID.

```spl
index=soc_incidents sourcetype="soc:incident" earliest=-24h
| spath
| search alert_name="SOC Lab PowerShell Test"
| sort 0 - _time
| dedup incident_id
| table _time incident_id host severity risk_score classification status analyst_verdict
| head 10
```

A new incident should show `needs_review` and `pending`. The exact score can change with host evidence. To test duplicate handling, wait for indexing, re-arm the alert webhook and resend the **same** `$alert` object without regenerating its timestamp.

### Submit the analyst review

Confirm that the ID belongs to your authorized synthetic test. Start the review webhook listener, then run this block.

```powershell
$review = @{
    incident_id = (Read-Host 'Enter the new SOC incident ID').Trim()
    verdict = 'false_positive'
    notes = 'Confirmed authorized synthetic PowerShell test.'
}
Send-SocLabEvent -Route 'soc-review' -Payload $review
```

The review requires a valid case ID and nonempty notes. Notes are trimmed and limited to 4,000 characters.

| Analyst verdict | Resulting status |
| --- | --- |
| `true_positive` or `false_positive` | `reviewed` |
| `inconclusive` | `needs_review` |
| `escalated` | `escalated` |

### Verify the review

Replace `SOC-946` with the ID from your run. HEC code `0` confirms acceptance. Allow time for indexing before checking the result.

```spl
index=soc_incidents sourcetype="soc:incident" earliest=-30d
| spath
| search incident_id="SOC-946"
| sort 0 - _time
| table _time incident_id classification analyst_verdict status analyst_notes
```

The newest row should show `false_positive` and `reviewed`. The original event remains available with its initial assessment. This preserves the distinction between the model's classification and the analyst's decision.

### Connect a live detection

After the synthetic test passes, publish the workflow and configure an authorized alert sender that can set the required header. Send the alert to `/webhook/soc-alert` with the host, event ID, timestamp and available process or indicator fields. If an alert action cannot set custom headers, use an authenticated forwarding method. Keep the review secret separate.

For a live validation, generate a harmless process event in the isolated lab, locate its Sysmon record in Splunk and confirm that a matching detection reaches n8n. Compare the host and timestamp at every stage. Exclude the incident index from detection searches to avoid feeding published cases back into the workflow.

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

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Webhook returns 404 | Re-arm the test listener or confirm that the published URL matches the active workflow. |
| Webhook returns 403 | Match the route's `X-SOC-Key` credential. Enter only the secret at the PowerShell prompt. |
| `ECONNREFUSED ::1:8089` | Check the Splunk service and IPv4 listener. The local lab used `127.0.0.1` when `localhost` resolved to IPv6. |
| Certificate validation fails | Install the issuing CA in the client trust store and use a hostname covered by the certificate. |
| REST or OpenRouter returns 401 | Check the provider, credential binding, token validity and single `Bearer` prefix. |
| HEC returns code 3 | Use the HEC credential with a single `Splunk` prefix. Check that the token is enabled. |
| Search returns `lastrow` without a result | Check the index, host, time window, source and field names in Splunk Search. |
| An AI node has no upstream output | Run the relevant branch from its trigger and inspect the preceding execution. Remove stale pinned responses. |
| Dashboard is empty after delivery | Verify indexing with the raw SPL query, then compare the dashboard time range, source and sourcetype. |

## Validation and limitations

- **Demonstrated in the lab** — authenticated test requests, Splunk incident retrieval, OpenRouter triage, PDF generation and HEC acceptance of incident and review events.
- **Separate checks for a complete deployment** — run both branches with unpinned data, confirm the latest dashboard state, exercise reputation lookups using approved test indicators and verify live detection forwarding.
- **Review AI output** — the initial model context omits some raw fields such as the full command line. Check candidate ATT&CK techniques and summaries against the original event. The sample case did not produce a populated technique field in Splunk.
- **Check for duplicates during outages** — the history lookup depends on indexed data. Simultaneous submissions, indexing delays or unavailable searches can allow duplicate incidents.

## Security and publishing checklist

- [ ] Export a clean copy with empty `pinData`. Inspect webhook headers, cookies, credential references, sample payloads and instance metadata before committing.
- [ ] Revoke any exposed tokens and replace webhook secrets. Keep live credentials out of Git history, screenshots and PDF samples.
- [ ] Limit the REST account to required searches and restrict HEC writes to the incident index.
- [ ] Review outbound data before enabling third-party services. Process names, aggregated evidence and prior case context may reach AI providers. Reputation services receive selected indicators.
- [ ] Redact hostnames, usernames, command lines and fingerprints in public samples. The fingerprint is reversible Base64URL data.
- [ ] Use only authorized systems and isolated test activity. Verify that TLS certificate validation is enabled before deployment.

## Author

**Ibrahim Parvez Parkar** · [GitHub](https://github.com/IbrahimParkar30) · [LinkedIn](https://www.linkedin.com/in/ibrahim-parkar-39aa86218)

Independent cybersecurity project focused on alert triage, evidence collection and analyst decision-making.
