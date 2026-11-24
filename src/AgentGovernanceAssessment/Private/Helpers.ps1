function Invoke-AgafGraphRequest {
    <#
    .SYNOPSIS
        Read-only GET against Microsoft Graph with paging and caching.
    .PARAMETER Uri
        Relative URI such as 'v1.0/policies/authorizationPolicy' or a full https URI.
    .PARAMETER Single
        The endpoint returns one object, not a collection.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [switch]$Single,
        [switch]$NoCache,
        [int]$MaxPages = 50
    )
    if ($Uri -notmatch '^https://') { $Uri = "https://graph.microsoft.com/$($Uri.TrimStart('/'))" }
    if (-not $NoCache -and $script:AgafCache.ContainsKey($Uri)) { return $script:AgafCache[$Uri] }

    $headers = @{ 'ConsistencyLevel' = 'eventual'; 'OData-Version' = '4.0' }
    Write-Verbose "GET $Uri"
    $response = Invoke-MgGraphRequest -Method GET -Uri $Uri -Headers $headers -OutputType PSObject -ErrorAction Stop

    if ($Single) {
        $result = $response
    }
    else {
        $items = [System.Collections.Generic.List[object]]::new()
        $page = 0
        while ($null -ne $response) {
            if ($response.PSObject.Properties.Name -contains 'value') {
                foreach ($v in @($response.value)) { if ($null -ne $v) { $items.Add($v) } }
            }
            $next = if ($response.PSObject.Properties.Name -contains '@odata.nextLink') { $response.'@odata.nextLink' } else { $null }
            $page++
            if (-not $next -or $page -ge $MaxPages) { break }
            Write-Verbose "GET $next"
            $response = Invoke-MgGraphRequest -Method GET -Uri $next -Headers $headers -OutputType PSObject -ErrorAction Stop
        }
        $result = $items.ToArray()
    }
    if (-not $NoCache) { $script:AgafCache[$Uri] = $result }
    return $result
}

function Get-AgafProperty {
    # Safe property read under StrictMode: returns $null when the property is missing.
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function New-AgafResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][ValidateSet('pass', 'partial', 'fail', 'investigate', 'na', 'skipped')][string]$Status,
        [Parameter(Mandatory)][string]$Detail,
        [object[]]$Data
    )
    [pscustomobject]@{
        Id        = $Id
        Status    = $Status
        Detail    = $Detail
        Data      = $Data
        CheckedAt = (Get-Date).ToUniversalTime().ToString('o')
    }
}

function Get-AgafAgentIdentity {
    <#
    .SYNOPSIS
        Lists Entra agent identities (servicePrincipal subtype). Tries v1.0 first, then beta.
    #>
    [CmdletBinding()]
    param([switch]$WithSponsors)
    $select = 'id,appId,displayName,createdDateTime,accountEnabled,agentIdentityBlueprintId'
    $expand = if ($WithSponsors) { '&$expand=sponsors($select=id)' } else { '' }
    foreach ($version in 'v1.0', 'beta') {
        try {
            return @(Invoke-AgafGraphRequest -Uri "$version/servicePrincipals/microsoft.graph.agentIdentity?`$select=$select&`$top=999$expand")
        }
        catch {
            Write-Verbose "Agent identities via $version failed: $($_.Exception.Message)"
            $lastError = $_
        }
    }
    throw $lastError
}

function Get-AgafBlueprint {
    [CmdletBinding()]
    param()
    foreach ($version in 'v1.0', 'beta') {
        try {
            return @(Invoke-AgafGraphRequest -Uri "$version/applications/microsoft.graph.agentIdentityBlueprint?`$select=id,appId,displayName,passwordCredentials,keyCredentials&`$top=999")
        }
        catch {
            Write-Verbose "Blueprints via $version failed: $($_.Exception.Message)"
            $lastError = $_
        }
    }
    throw $lastError
}

function Get-AgafConditionalAccessPolicy {
    [CmdletBinding()]
    param()
    @(Invoke-AgafGraphRequest -Uri 'beta/identity/conditionalAccess/policies')
}

function Test-AgafIsAgentPolicy {
    # True when a CA policy targets agent identities or agent users.
    param($Policy)
    $conditions = Get-AgafProperty $Policy 'conditions'
    $clientApps = Get-AgafProperty $conditions 'clientApplications'
    $includeAgents = @(Get-AgafProperty $clientApps 'includeAgentIdServicePrincipals') | Where-Object { $_ }
    $agentFilter = Get-AgafProperty $clientApps 'agentIdServicePrincipalFilter'
    $users = Get-AgafProperty $conditions 'users'
    $includeUsers = @(Get-AgafProperty $users 'includeUsers') | Where-Object { $_ }
    $agentsBlock = Get-AgafProperty $conditions 'agents'
    $includeAgentUsers = @(Get-AgafProperty $agentsBlock 'includeAgentUsers') | Where-Object { $_ }
    return ($includeAgents.Count -gt 0) -or ($null -ne $agentFilter) -or ($includeUsers -contains 'AllAgentIdUsers') -or ($includeAgentUsers.Count -gt 0)
}

function Format-AgafList {
    param([object[]]$Items, [int]$Max = 10)
    $items = @($Items | Where-Object { $_ })
    if (-not $items.Count) { return '' }
    $shown = $items | Select-Object -First $Max
    $text = ($shown | ForEach-Object { "  - $_" }) -join "`n"
    if ($items.Count -gt $Max) { $text += "`n  - and $($items.Count - $Max) more" }
    return $text
}
