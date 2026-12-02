function Get-AgafControl {
    <#
    .SYNOPSIS
        Lists the 48 AGAF controls, with their pillar, level, sources and whether they are automated.
    .EXAMPLE
        Get-AgafControl | Where-Object Automated | Format-Table Id, Pillar, Level, Title
    #>
    [CmdletBinding()]
    param([string]$Id)
    $catalog = Get-Content -Raw -Path (Join-Path $script:AgafRoot 'Assets/controls.json') | ConvertFrom-Json
    $items = $catalog.controls | ForEach-Object {
        [pscustomobject]@{
            Id = $_.id; Pillar = $_.pillar; Level = $_.level; Sources = ($_.sources -join ' '); Risk = $_.risk
            UserImpact = $_.userImpact; Effort = $_.effort; Automated = $_.automated; Preview = $_.preview; Licences = ($_.licences -join ', '); Title = $_.title; Evidence = $_.evidence
        }
    }
    if ($Id) { $items = $items | Where-Object Id -eq $Id }
    $items
}

function Invoke-AgafAssessment {
    <#
    .SYNOPSIS
        Runs the automated AGAF checks and writes a JSON result file and an interactive HTML report.
    .DESCRIPTION
        Read-only. Runs every automated check it can with the current connections, records the result
        for each agent source the control applies to, and embeds the results in the HTML report.
        Manual controls stay "Not assessed" so the assessor can complete them in the report.
    .PARAMETER OutputFolder
        Folder for the report. Default: .\AgafReport-<yyyyMMdd-HHmm>
    .PARAMETER Organization
        Label shown in the report, for example a subsidiary name.
    .PARAMETER PreviousResults
        JSON file from an earlier run or exported from the report. Manual results, owners, notes and
        roadmap dates are kept; automated results are replaced by the new run.
    .PARAMETER ProtectReport
        Encrypts the results inside the HTML report and the JSON file with a passphrase
        (AES-256-GCM, key derived with PBKDF2-SHA256). You are asked for it twice; the report asks for it
        when opened. Share the passphrase through another channel than the files.
    .PARAMETER ReportPassphrase
        Passphrase as a SecureString, for unattended runs. Implies -ProtectReport.
    .PARAMETER NoOpen
        Do not open the report at the end.
    .EXAMPLE
        Invoke-AgafAssessment
    .EXAMPLE
        Invoke-AgafAssessment -Organization 'Contoso France' -PreviousResults .\agaf-contoso-2026-11-01.json
    #>
    [CmdletBinding()]
    param(
        [string]$OutputFolder = (Join-Path (Get-Location) ("AgafReport-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmm'))),
        [string]$Organization,
        [string]$PreviousResults,
        [switch]$ProtectReport,
        [securestring]$ReportPassphrase,
        [switch]$NoOpen
    )
    if ($ReportPassphrase) { $ProtectReport = $true }
    if ($ProtectReport -and -not $ReportPassphrase) { $ReportPassphrase = Read-AgafPassphrase }
    if (-not (Get-MgContext)) { throw 'Not connected. Run Connect-AgafAssessment first.' }
    $script:AgafCache = @{}
    $catalog = (Get-Content -Raw -Path (Join-Path $script:AgafRoot 'Assets/controls.json') | ConvertFrom-Json).controls
    $byId = @{}; foreach ($c in $catalog) { $byId[$c.id] = $c }

    $checks = [ordered]@{
        'INV-06' = 'Test-AgafINV06'; 'IDN-01' = 'Test-AgafIDN01'; 'IDN-03' = 'Test-AgafIDN03'; 'IDN-04' = 'Test-AgafIDN04'
        'IDN-05' = 'Test-AgafIDN05'; 'ACC-01' = 'Test-AgafACC01'; 'ACC-02' = 'Test-AgafACC02'; 'ACC-03' = 'Test-AgafACC03'
        'ACC-04' = 'Test-AgafACC04'; 'ACC-05' = 'Test-AgafACC05'; 'NET-01' = 'Test-AgafNET01'; 'NET-06' = 'Test-AgafNET06'; 'DAT-01' = 'Test-AgafDAT01'
        'DET-01' = 'Test-AgafDET01'; 'DET-02' = 'Test-AgafDET02'; 'CST-06' = 'Test-AgafCST06'; 'AUD-01' = 'Test-AgafAUD01'
    }

    # Tenant details
    $org = @(Invoke-AgafGraphRequest -Uri 'v1.0/organization?$select=id,displayName,verifiedDomains')[0]
    $initial = @($org.verifiedDomains | Where-Object { $_.isInitial })[0].name
    $orgLabel = if ($Organization) { $Organization } else { $org.displayName }

    # Start from previous results when given
    $state = [ordered]@{
        schema = 1
        meta   = [ordered]@{}
        scope  = [ordered]@{ S1 = $true; S2 = $true; S3 = $true; S4 = $true }
        res    = [ordered]@{}; auto = [ordered]@{}; notes = [ordered]@{}; owner = [ordered]@{}; x = [ordered]@{}
    }
    if ($PreviousResults) {
        $prev = Get-Content -Raw -Path $PreviousResults | ConvertFrom-Json -AsHashtable
        foreach ($k in 'scope', 'res', 'notes', 'owner', 'x', 'roadmap', 'lic') { if ($prev.ContainsKey($k) -and $prev[$k]) { $state[$k] = $prev[$k] } }
        if (-not $Organization -and $prev.meta -and $prev.meta.org) { $orgLabel = $prev.meta.org }
    }
    $state.meta = [ordered]@{
        org         = $orgLabel
        tenantId    = $org.id
        tenantName  = $initial
        generatedAt = (Get-Date).ToUniversalTime().ToString('o')
        tool        = "AgentGovernanceAssessment PowerShell $((Get-Module AgentGovernanceAssessment).Version)"
        mode        = 'tenant'
        account     = (Get-MgContext).Account
    }

    # Licences: pre-fill from subscribed SKUs, keep what the assessor ticked before
    if (-not $state.Contains('lic') -or -not $state['lic']) { $state['lic'] = [ordered]@{} }
    try {
        $lic = Get-AgafLicence
        foreach ($k in $lic.Owned.Keys) { $state['lic'][$k] = $true }
        $state.meta.licDetectedAt = (Get-Date).ToUniversalTime().ToString('o')
        $state.meta.licEvidence = $lic.Evidence
    }
    catch { Write-Warning "Licences not detected: $($_.Exception.Message)" }

    $summary = [System.Collections.Generic.List[object]]::new()
    $i = 0
    foreach ($id in $checks.Keys) {
        $i++
        Write-Progress -Activity 'Agent Governance Assessment' -Status "$id ($i of $($checks.Count))" -PercentComplete ($i / $checks.Count * 100)
        try {
            $r = & $checks[$id]
        }
        catch {
            $r = New-AgafResult -Id $id -Status 'investigate' -Detail "Check could not run: $($_.Exception.Message)"
        }
        $summary.Add([pscustomobject]@{ Id = $id; Status = $r.Status; Detail = ($r.Detail -split "`n")[0] })
        if ($r.Status -eq 'skipped') { continue }

        $state.auto[$id] = [ordered]@{ status = $r.Status; detail = $r.Detail; checkedAt = $r.CheckedAt }
        if ($id -like 'AUD-*' -or $id -like 'CP-*' -or $id -like 'DAR-*') {
            $state.x[$id] = ($r.Status -eq 'pass')
            continue
        }
        if (-not $state.res.Contains($id)) { $state.res[$id] = [ordered]@{} }
        foreach ($s in $byId[$id].sources) {
            # Tenant-wide Entra checks apply to the cloud sources of the control; local agents (S4) stay manual
            if ($s -eq 'S4' -and $id -notin 'NET-01', 'DET-01') { continue }
            $state.res[$id][$s] = $r.Status
        }
    }
    Write-Progress -Activity 'Agent Governance Assessment' -Completed

    # Write outputs
    New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
    $json = $state | ConvertTo-Json -Depth 20
    $suffix = if ($ProtectReport) { '.enc.json' } else { '.json' }
    $jsonPath = Join-Path $OutputFolder ("agaf-results-{0}{1}" -f ($initial -replace '[^a-zA-Z0-9]+', '-'), $suffix)
    $compact = $state | ConvertTo-Json -Depth 20 -Compress
    if ($ProtectReport) {
        $envelope = Protect-AgafData -Json $compact -Passphrase $ReportPassphrase
        Set-Content -Path $jsonPath -Value $envelope -Encoding utf8
    }
    else {
        Set-Content -Path $jsonPath -Value $json -Encoding utf8
    }

    # The steering deck library ships with the report: no script is loaded from the internet
    $vendorOut = Join-Path $OutputFolder 'vendor'
    New-Item -ItemType Directory -Path $vendorOut -Force | Out-Null
    Copy-Item -Path (Join-Path $script:AgafRoot 'Assets/vendor/*') -Destination $vendorOut -Force

    $template = Get-Content -Raw -Path (Join-Path $script:AgafRoot 'Assets/report-template.html')
    $embedded = $(if ($ProtectReport) { $envelope } else { $compact }) -replace '</', '<\/'
    $html = $template.Replace('__AGAF_DATA__', $embedded)
    $htmlPath = Join-Path $OutputFolder 'AgentGovernanceAssessmentReport.html'
    Set-Content -Path $htmlPath -Value $html -Encoding utf8

    $summary | Format-Table -AutoSize | Out-Host
    Write-Host "Report: $htmlPath" -ForegroundColor Cyan
    Write-Host "Results: $jsonPath" -ForegroundColor Cyan
    if ($ProtectReport) {
        Write-Host 'Report and results are encrypted. Share the passphrase through another channel than the files.' -ForegroundColor Green
    }
    else {
        Write-Warning 'The report and the JSON file contain tenant configuration in clear text. Treat them as an audit report, or rerun with -ProtectReport.'
    }
    Write-Host "$(($catalog | Where-Object { -not $_.automated }).Count) manual controls are left 'Not assessed': complete them in the report, then export the JSON." -ForegroundColor Yellow
    if (-not $NoOpen) { Invoke-Item $htmlPath }
    [pscustomobject]@{ ReportPath = $htmlPath; ResultsPath = $jsonPath; Checks = $summary }
}
