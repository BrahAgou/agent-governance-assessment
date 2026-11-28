function Test-AgafNET01 {
    # NET-01 Agent traffic goes through Global Secure Access
    try { $profiles = @(Invoke-AgafGraphRequest -Uri 'beta/networkAccess/forwardingProfiles') }
    catch {
        return New-AgafResult -Id 'NET-01' -Status 'investigate' -Detail "Global Secure Access is not readable ($($_.Exception.Message)). It may not be licensed or activated."
    }
    $internet = @($profiles | Where-Object { $_.trafficForwardingType -eq 'internet' -and $_.state -eq 'enabled' })
    if (-not $internet.Count) {
        return New-AgafResult -Id 'NET-01' -Status 'fail' -Detail 'The Internet Access traffic forwarding profile of Global Secure Access is not enabled.'
    }
    New-AgafResult -Id 'NET-01' -Status 'investigate' -Detail 'Internet Access forwarding is enabled. Confirm a profile scoped to agent sessions (preview for local agents) and that agent traffic appears in GSA logs.'
}

function Test-AgafDET02 {
    # DET-02 Risky agents are triaged
    $agents = Get-AgafAgentIdentity
    $ids = @{}; foreach ($a in $agents) { $ids[$a.id] = $a.displayName }
    $risky = $null; $source = ''
    foreach ($uri in 'beta/identityProtection/riskyAgents', 'v1.0/identityProtection/riskyServicePrincipals') {
        try { $risky = @(Invoke-AgafGraphRequest -Uri "$uri`?`$filter=riskState eq 'atRisk'"); $source = $uri; break }
        catch { Write-Verbose "$uri not available: $($_.Exception.Message)" }
    }
    if ($null -eq $risky) {
        return New-AgafResult -Id 'DET-02' -Status 'investigate' -Detail 'Risky agent data is not readable. It needs IdentityRiskyServicePrincipal.Read.All and Entra ID P2 / Entra Suite.'
    }
    if ($source -like '*riskyServicePrincipals') {
        $risky = @($risky | Where-Object { $ids.ContainsKey((Get-AgafProperty $_ 'id')) })
    }
    if (-not $risky.Count) {
        return New-AgafResult -Id 'DET-02' -Status 'pass' -Detail "No agent is currently at risk (source: $source). Confirm the triage SLA is documented."
    }
    $stale = @($risky | Where-Object { $d = Get-AgafProperty $_ 'riskLastUpdatedDateTime'; $d -and [datetime]$d -lt (Get-Date).AddDays(-7) })
    $names = $risky | ForEach-Object { "$($_.displayName) [$(Get-AgafProperty $_ 'riskLevel')]" }
    $status = if ($stale.Count) { 'fail' } else { 'partial' }
    New-AgafResult -Id 'DET-02' -Status $status -Detail ("$($risky.Count) agent(s) at risk, $($stale.Count) untriaged for more than 7 days:`n" + (Format-AgafList $names))
}

function Test-AgafDET01 {
    # DET-01 Entra logs sent to a SIEM (requires -IncludeAzure)
    if (-not $script:AgafConnection.Azure) {
        return New-AgafResult -Id 'DET-01' -Status 'skipped' -Detail 'Not checked. Run Connect-AgafAssessment -IncludeAzure to read Entra diagnostic settings.'
    }
    $token = Get-AgafArmToken -TenantId $script:AgafIsolated['azureTenant'] -UseDeviceCode:([bool]$script:AgafIsolated['azureDeviceCode'])
    $resp = Invoke-RestMethod -Uri 'https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01' -Headers @{ Authorization = "Bearer $token" } -ErrorAction Stop
    $enabled = @{}
    foreach ($s in @($resp.value)) {
        $dest = (Get-AgafProperty $s.properties 'workspaceId') -or (Get-AgafProperty $s.properties 'eventHubAuthorizationRuleId') -or (Get-AgafProperty $s.properties 'storageAccountId')
        foreach ($l in @($s.properties.logs)) { if ($l.enabled -and $dest) { $enabled[$l.category] = $true } }
    }
    $needed = 'AuditLogs', 'ServicePrincipalSignInLogs'
    $missing = @($needed | Where-Object { -not $enabled.ContainsKey($_) })
    $status = if (-not $missing.Count) { 'pass' } elseif ($missing.Count -lt $needed.Count) { 'partial' } else { 'fail' }
    $detail = "Categories exported: $((@($enabled.Keys) | Sort-Object) -join ', ')."
    if ($missing.Count) { $detail += " Missing: $($missing -join ', ')." }
    $detail += ' Confirm retention of at least 180 days in the destination.'
    New-AgafResult -Id 'DET-01' -Status $status -Detail $detail
}

function Test-AgafDAT01 {
    # DAT-01 DLP for Copilot (requires -IncludePurview)
    if (-not $script:AgafConnection.Purview) {
        return New-AgafResult -Id 'DAT-01' -Status 'skipped' -Detail 'Not checked. Run Connect-AgafAssessment -IncludePurview to read DLP policies.'
    }
    # Read at connection time in a separate process (see Private/Isolation.ps1)
    $data = $script:AgafIsolated['exchange']
    if (-not $data -or $null -eq (Get-AgafProperty $data 'dlp')) { throw 'DLP policies were not read at connection time.' }
    $copilot = @(@($data.dlp) | Where-Object { $_.copilot } | ForEach-Object { [pscustomobject]@{ Name = $_.name; Mode = $_.mode } })
    if (-not $copilot.Count) {
        return New-AgafResult -Id 'DAT-01' -Status 'fail' -Detail 'No DLP policy covers the Microsoft 365 Copilot and agents location.'
    }
    $on = @($copilot | Where-Object { $_.Mode -eq 'Enable' })
    $status = if ($on.Count) { 'pass' } else { 'partial' }
    New-AgafResult -Id 'DAT-01' -Status $status -Detail ("DLP policies for Copilot and agents:`n" + (Format-AgafList ($copilot | ForEach-Object { "$($_.Name) [$($_.Mode)]" })) + "`nConfirm they block processing of restricted sensitivity labels.")
}

function Test-AgafAUD01 {
    # AUD-01 Unified audit log on (requires -IncludeExchange)
    if (-not $script:AgafConnection.Exchange) {
        return New-AgafResult -Id 'AUD-01' -Status 'skipped' -Detail 'Not checked. Run Connect-AgafAssessment -IncludeExchange to read the audit configuration.'
    }
    # Read at connection time in a separate process (see Private/Isolation.ps1)
    $data = $script:AgafIsolated['exchange']
    $audit = if ($data) { Get-AgafProperty $data 'audit' } else { $null }
    if (-not $audit) { throw 'The audit configuration was not read at connection time.' }
    if ($audit.unifiedAuditLogIngestionEnabled) {
        return New-AgafResult -Id 'AUD-01' -Status 'pass' -Detail 'Unified audit log ingestion is enabled. Agent operations (InvokeAgent, ExecuteToolBySDK) are searchable in Purview Audit.'
    }
    New-AgafResult -Id 'AUD-01' -Status 'fail' -Detail 'Unified audit log ingestion is disabled.'
}
