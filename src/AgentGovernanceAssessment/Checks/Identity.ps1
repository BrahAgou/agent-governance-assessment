function Test-AgafIDN01 {
    # IDN-01 Each agent has its own Entra Agent ID
    $agents = Get-AgafAgentIdentity
    if (-not $agents.Count) {
        return New-AgafResult -Id 'IDN-01' -Status 'fail' -Detail 'No Entra agent identity found in the tenant. Agents run with user accounts, shared app registrations or no Entra identity.'
    }
    $blueprints = @($agents | Group-Object { Get-AgafProperty $_ 'agentIdentityBlueprintId' })
    New-AgafResult -Id 'IDN-01' -Status 'investigate' -Detail ("{0} agent identities found, created from {1} blueprint(s). Compare this count with the Agent 365 registry and each platform's own inventory: every agent should have one." -f $agents.Count, $blueprints.Count) -Data ($agents | Select-Object -First 200 displayName, id, createdDateTime)
}

function Test-AgafIDN03 {
    # IDN-03 Agents are created from agent identity blueprints
    $agents = Get-AgafAgentIdentity
    if (-not $agents.Count) {
        return New-AgafResult -Id 'IDN-03' -Status 'investigate' -Detail 'No agent identity found, so blueprint usage cannot be measured yet.'
    }
    $linked = @($agents | Where-Object { Get-AgafProperty $_ 'agentIdentityBlueprintId' })
    $pct = [math]::Round($linked.Count / $agents.Count * 100)
    $status = if ($pct -eq 100) { 'pass' } elseif ($pct -ge 80) { 'partial' } else { 'fail' }
    $orphans = $agents | Where-Object { -not (Get-AgafProperty $_ 'agentIdentityBlueprintId') } | ForEach-Object { $_.displayName }
    $detail = "$($linked.Count) of $($agents.Count) agent identities are linked to a blueprint ($pct%)."
    if ($orphans) { $detail += "`nNot linked:`n" + (Format-AgafList $orphans) }
    $detail += "`nAlso review that each blueprint carries only the permissions its agents need."
    New-AgafResult -Id 'IDN-03' -Status $status -Detail $detail
}

function Test-AgafIDN04 {
    # IDN-04 No long-lived secrets on agent identity blueprints
    $blueprints = Get-AgafBlueprint
    if (-not $blueprints.Count) {
        return New-AgafResult -Id 'IDN-04' -Status 'investigate' -Detail 'No agent identity blueprint found. Check app registrations used by Foundry and third-party agents for client secrets.'
    }
    $now = Get-Date
    $withSecret = @(); $longLived = @()
    foreach ($bp in $blueprints) {
        $secrets = @(Get-AgafProperty $bp 'passwordCredentials') | Where-Object { $_ }
        if ($secrets.Count) {
            $withSecret += $bp.displayName
            foreach ($s in $secrets) {
                $end = Get-AgafProperty $s 'endDateTime'
                if ($end -and ([datetime]$end - $now).TotalDays -gt 180) { $longLived += "$($bp.displayName) (expires $(([datetime]$end).ToString('yyyy-MM-dd')))" }
            }
        }
    }
    if (-not $withSecret.Count) {
        return New-AgafResult -Id 'IDN-04' -Status 'pass' -Detail "None of the $($blueprints.Count) blueprints uses a client secret. Credentials are certificates, federated credentials or managed identities."
    }
    $status = if ($longLived.Count) { 'fail' } else { 'partial' }
    $detail = "$($withSecret.Count) of $($blueprints.Count) blueprints use client secrets:`n" + (Format-AgafList $withSecret)
    if ($longLived.Count) { $detail += "`nSecrets valid for more than 180 days:`n" + (Format-AgafList $longLived) }
    $detail += "`nPrefer federated identity credentials or managed identities."
    New-AgafResult -Id 'IDN-04' -Status $status -Detail $detail
}

function Test-AgafIDN05 {
    # IDN-05 Each agent identity has a human sponsor
    try { $agents = Get-AgafAgentIdentity -WithSponsors }
    catch { $agents = $null }
    if ($null -eq $agents) {
        $agents = Get-AgafAgentIdentity
        foreach ($a in ($agents | Select-Object -First 300)) {
            try {
                $sp = @(Invoke-AgafGraphRequest -Uri "beta/servicePrincipals/$($a.id)/microsoft.graph.agentIdentity/sponsors?`$select=id")
                $a | Add-Member -NotePropertyName sponsors -NotePropertyValue $sp -Force
            }
            catch { $a | Add-Member -NotePropertyName sponsors -NotePropertyValue @() -Force }
        }
    }
    if (-not $agents.Count) {
        return New-AgafResult -Id 'IDN-05' -Status 'investigate' -Detail 'No agent identity found.'
    }
    $without = @($agents | Where-Object { -not @(Get-AgafProperty $_ 'sponsors' | Where-Object { $_ }).Count })
    $with = $agents.Count - $without.Count
    $pct = [math]::Round($with / $agents.Count * 100)
    $status = if ($pct -eq 100) { 'pass' } elseif ($pct -ge 80) { 'partial' } else { 'fail' }
    $detail = "$with of $($agents.Count) agent identities have at least one sponsor ($pct%)."
    if ($without.Count) { $detail += "`nNo sponsor:`n" + (Format-AgafList ($without | ForEach-Object { $_.displayName })) }
    $detail += "`nAccess reviews on agent identities are not checked automatically: confirm them in Entra ID Governance."
    New-AgafResult -Id 'IDN-05' -Status $status -Detail $detail
}

function Test-AgafINV06 {
    # INV-06 Inactive agents (no sign-in for 90 days)
    $agents = Get-AgafAgentIdentity
    if (-not $agents.Count) {
        return New-AgafResult -Id 'INV-06' -Status 'investigate' -Detail 'No agent identity found.'
    }
    $activity = @{}
    try {
        foreach ($row in (Invoke-AgafGraphRequest -Uri 'beta/reports/servicePrincipalSignInActivities?$top=999')) {
            $last = Get-AgafProperty (Get-AgafProperty $row 'lastSignInActivity') 'lastSignInDateTime'
            if ($row.appId) { $activity[$row.appId] = $last }
        }
    }
    catch {
        return New-AgafResult -Id 'INV-06' -Status 'investigate' -Detail "Sign-in activity report not readable ($($_.Exception.Message)). It needs AuditLog.Read.All and Entra ID P1."
    }
    $cutoff = (Get-Date).AddDays(-90)
    $inactive = @($agents | Where-Object {
            $created = Get-AgafProperty $_ 'createdDateTime'
            $last = if ($_.appId -and $activity.ContainsKey($_.appId)) { $activity[$_.appId] } else { $null }
            ($created -and [datetime]$created -lt $cutoff) -and (-not $last -or [datetime]$last -lt $cutoff)
        })
    $detail = "$($inactive.Count) of $($agents.Count) agent identities older than 90 days show no sign-in in the last 90 days (matched on appId, so agents sharing a blueprint share activity)."
    if ($inactive.Count) { $detail += "`n" + (Format-AgafList ($inactive | ForEach-Object { $_.displayName })) }
    $detail += "`nThe control passes only when inactive agents are retired automatically: confirm the lifecycle rule."
    New-AgafResult -Id 'INV-06' -Status 'investigate' -Detail $detail
}
