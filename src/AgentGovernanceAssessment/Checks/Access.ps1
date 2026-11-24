function Get-AgafPolicyState {
    param($Policies)
    $enabled = @($Policies | Where-Object { $_.state -eq 'enabled' })
    $report  = @($Policies | Where-Object { $_.state -eq 'enabledForReportingButNotEnforced' })
    [pscustomobject]@{ Enabled = $enabled; ReportOnly = $report }
}

function Test-AgafACC01 {
    # ACC-01 CA targets agent identities acting as an application; default deny
    $agentPolicies = @(Get-AgafConditionalAccessPolicy | Where-Object { Test-AgafIsAgentPolicy $_ })
    if (-not $agentPolicies.Count) {
        return New-AgafResult -Id 'ACC-01' -Status 'fail' -Detail 'No Conditional Access policy targets agent identities (includeAgentIdServicePrincipals) or agent users.'
    }
    $st = Get-AgafPolicyState $agentPolicies
    $blocking = @($st.Enabled | Where-Object { @(Get-AgafProperty (Get-AgafProperty $_ 'grantControls') 'builtInControls') -contains 'block' })
    $names = $agentPolicies | ForEach-Object { "$($_.displayName) [$($_.state)]" }
    if ($blocking.Count) {
        $status = 'pass'; $lead = "$($blocking.Count) enabled policy(ies) block agent access by default."
    }
    elseif ($st.Enabled.Count) {
        $status = 'partial'; $lead = 'Agent policies are enabled but none uses a block grant, so there is no default deny.'
    }
    else {
        $status = 'partial'; $lead = 'Agent policies exist in report-only mode only.'
    }
    New-AgafResult -Id 'ACC-01' -Status $status -Detail ("$lead`nPolicies targeting agents:`n" + (Format-AgafList $names))
}

function Test-AgafACC02 {
    # ACC-02 OBO agents: CA targets users and resources
    $policies = @(Get-AgafConditionalAccessPolicy | Where-Object { $_.state -eq 'enabled' })
    $userAll = @($policies | Where-Object {
            $u = Get-AgafProperty (Get-AgafProperty $_ 'conditions') 'users'
            $a = Get-AgafProperty (Get-AgafProperty $_ 'conditions') 'applications'
            (@(Get-AgafProperty $u 'includeUsers') -contains 'All') -and (@(Get-AgafProperty $a 'includeApplications') -contains 'All')
        })
    if (-not $userAll.Count) {
        return New-AgafResult -Id 'ACC-02' -Status 'fail' -Detail 'No enabled policy covers all users on all resources. Agents acting on behalf of users inherit no baseline control.'
    }
    New-AgafResult -Id 'ACC-02' -Status 'investigate' -Detail ("$($userAll.Count) enabled policy(ies) cover all users on all resources. For on-behalf-of agents the user is the token subject, so confirm these policies also cover agent resources (Agent 365, MCP servers, APIs).`n" + (Format-AgafList ($userAll | ForEach-Object { $_.displayName })))
}

function Test-AgafACC03 {
    # ACC-03 CA blocks high-risk agents
    $agentPolicies = @(Get-AgafConditionalAccessPolicy | Where-Object { Test-AgafIsAgentPolicy $_ })
    $risk = @($agentPolicies | Where-Object {
            $json = $_ | ConvertTo-Json -Depth 20 -Compress
            $json -match '"(agentIdRiskLevels|servicePrincipalRiskLevels)":\s*(\[\s*")?(low|medium|high)'
        })
    if (-not $risk.Count) {
        return New-AgafResult -Id 'ACC-03' -Status 'fail' -Detail 'No agent Conditional Access policy uses an agent risk condition. Risk-based CA for agents is in preview.'
    }
    $st = Get-AgafPolicyState $risk
    $status = if ($st.Enabled.Count) { 'pass' } else { 'partial' }
    New-AgafResult -Id 'ACC-03' -Status $status -Detail ("Risk-based agent policies:`n" + (Format-AgafList ($risk | ForEach-Object { "$($_.displayName) [$($_.state)]" })))
}

function Test-AgafACC04 {
    # ACC-04 No broad application or delegated permissions on agent identities
    $broad = @(
        'Sites.Read.All', 'Sites.ReadWrite.All', 'Sites.FullControl.All', 'Files.Read.All', 'Files.ReadWrite.All',
        'Mail.Read', 'Mail.ReadWrite', 'Mail.Send', 'Chat.Read.All', 'Chat.ReadWrite.All', 'ChannelMessage.Read.All',
        'Directory.ReadWrite.All', 'User.ReadWrite.All', 'Group.ReadWrite.All', 'Application.ReadWrite.All',
        'AppRoleAssignment.ReadWrite.All', 'RoleManagement.ReadWrite.Directory'
    )
    $agents = Get-AgafAgentIdentity
    if (-not $agents.Count) {
        return New-AgafResult -Id 'ACC-04' -Status 'investigate' -Detail 'No agent identity found.'
    }
    $graphSp = Invoke-AgafGraphRequest -Uri "v1.0/servicePrincipals(appId='00000003-0000-0000-c000-000000000000')?`$select=id,appRoles" -Single
    $roleMap = @{}
    foreach ($r in @($graphSp.appRoles)) { $roleMap[[string]$r.id] = $r.value }

    $findings = [System.Collections.Generic.List[string]]::new()
    $sample = @($agents | Select-Object -First 300)
    foreach ($a in $sample) {
        try {
            foreach ($as in (Invoke-AgafGraphRequest -Uri "v1.0/servicePrincipals/$($a.id)/appRoleAssignments" -NoCache)) {
                if ($as.resourceId -eq $graphSp.id) {
                    $v = $roleMap[[string]$as.appRoleId]
                    if ($broad -contains $v) { $findings.Add("$($a.displayName): $v (application)") }
                }
            }
            foreach ($g in (Invoke-AgafGraphRequest -Uri "v1.0/oauth2PermissionGrants?`$filter=clientId eq '$($a.id)'" -NoCache)) {
                foreach ($scope in ($g.scope -split ' ' | Where-Object { $_ })) {
                    if ($broad -contains $scope) { $findings.Add("$($a.displayName): $scope (delegated)") }
                }
            }
        }
        catch { Write-Verbose "Permissions of $($a.displayName) not readable: $($_.Exception.Message)" }
    }
    $note = if ($agents.Count -gt 300) { " (first 300 of $($agents.Count) checked)" } else { '' }
    if (-not $findings.Count) {
        return New-AgafResult -Id 'ACC-04' -Status 'pass' -Detail "No broad Microsoft Graph permission found on $($sample.Count) agent identities$note."
    }
    New-AgafResult -Id 'ACC-04' -Status 'fail' -Detail ("$($findings.Count) broad Microsoft Graph permission(s) on agent identities$note. Confirm each is approved, or scope it (Sites.Selected, mailbox-scoped access):`n" + (Format-AgafList $findings 15))
}

function Test-AgafACC05 {
    # ACC-05 User consent disabled, admin consent workflow enabled
    $auth = Invoke-AgafGraphRequest -Uri 'v1.0/policies/authorizationPolicy' -Single
    if ($auth.PSObject.Properties.Name -contains 'value') { $auth = @($auth.value)[0] }
    $assigned = @(Get-AgafProperty (Get-AgafProperty $auth 'defaultUserRolePermissions') 'permissionGrantPoliciesAssigned')
    $userConsent = @($assigned | Where-Object { $_ -match '^ManagePermissionGrantsForSelf\.' })
    $workflow = Invoke-AgafGraphRequest -Uri 'v1.0/policies/adminConsentRequestPolicy' -Single
    $wfOn = [bool](Get-AgafProperty $workflow 'isEnabled')

    $consentOff = -not $userConsent.Count
    $status = if ($consentOff -and $wfOn) { 'pass' } elseif ($consentOff -or $wfOn) { 'partial' } else { 'fail' }
    $detail = if ($consentOff) { 'User consent to apps is disabled.' } else { "User consent is allowed by: $($userConsent -join ', ')." }
    $detail += if ($wfOn) { ' Admin consent workflow is enabled.' } else { ' Admin consent workflow is disabled.' }
    New-AgafResult -Id 'ACC-05' -Status $status -Detail $detail
}
