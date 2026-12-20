[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidateSet('Alert','Review')][string]$Mode,
 [string]$IncidentId
)
$ErrorActionPreference = 'Stop'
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

if ($Mode -eq 'Alert') {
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
} else {
 if ($IncidentId -cnotmatch '^SOC-[A-Za-z0-9_-]{1,80}$') {throw 'Supply -IncidentId for the authorized synthetic case.'}
 if ((Read-Host "Type $IncidentId to confirm this is the synthetic test and submit false_positive") -cne $IncidentId) {throw 'Cancelled'}
 Send-SocLabEvent -Route 'soc-review' -Payload @{incident_id=$IncidentId;verdict='false_positive';notes='Confirmed authorized synthetic PowerShell test.'}
}

