# Installation and operations

[Project overview](README.md) · [Setup](#setup) · [Demo](#run-the-demo) · [Troubleshooting](#troubleshooting)

**Existing installations** — The workflow uses `source="soc-lab"` for new cases. Older events with a different source remain in Splunk but fall outside the dashboard, history and review filters. Start with a fresh test incident. Keep only one published workflow per webhook path.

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

The workflow uses certificate validation. Configure trust for your Splunk certificate and use matching hostnames in all six Splunk HTTP nodes.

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

## Safe operation

- Export a clean copy with empty `pinData`. Inspect webhook headers, cookies, credential references, sample payloads and instance metadata before committing.
- Revoke any exposed tokens and replace webhook secrets. Keep live credentials out of Git history, screenshots and PDF samples.
- Limit the REST account to required searches and restrict HEC writes to the incident index.
- Review outbound data before enabling third-party services. Process names, aggregated evidence and prior case context may reach AI providers. Reputation services receive selected indicators.
- Redact hostnames, usernames, command lines and fingerprints in public samples. The fingerprint is reversible Base64URL data.
- Use only authorized systems and isolated test activity. Verify that TLS certificate validation is enabled before deployment.
