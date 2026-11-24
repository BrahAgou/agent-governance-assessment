function Invoke-AgafArmRequest {
    # Read-only GET against Azure Resource Manager, with paging. Requires Connect-AgafAssessment -IncludeAzure.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Uri, [switch]$Single)
    if ($Uri -notmatch '^https://') { $Uri = "https://management.azure.com/$($Uri.TrimStart('/'))" }
    if (-not $script:AgafCache.ContainsKey('armToken')) {
        $tok = Get-AzAccessToken -ResourceUrl 'https://management.azure.com' -ErrorAction Stop
        $script:AgafCache['armToken'] = if ($tok.Token -is [securestring]) { ConvertFrom-SecureString $tok.Token -AsPlainText } else { $tok.Token }
    }
    $headers = @{ Authorization = "Bearer $($script:AgafCache['armToken'])" }
    Write-Verbose "ARM GET $Uri"
    $resp = Invoke-RestMethod -Uri $Uri -Headers $headers -ErrorAction Stop
    if ($Single) { return $resp }
    $items = [System.Collections.Generic.List[object]]::new()
    $page = 0
    while ($null -ne $resp) {
        foreach ($v in @(Get-AgafProperty $resp 'value')) { if ($null -ne $v) { $items.Add($v) } }
        $next = Get-AgafProperty $resp 'nextLink'
        $page++
        if (-not $next -or $page -ge 20) { break }
        $resp = Invoke-RestMethod -Uri $next -Headers $headers -ErrorAction Stop
    }
    $items.ToArray()
}

function Get-AgafAiGatewayInventory {
    <#
    .SYNOPSIS
        Finds AI gateways (Azure API Management instances exposing model or MCP APIs), their token policies,
        and model resources (Azure OpenAI / Foundry) that can still be called directly.
    #>
    [CmdletBinding()]
    param()
    if ($script:AgafCache.ContainsKey('aiGateway')) { return $script:AgafCache['aiGateway'] }

    $modelHost = 'openai\.azure\.com|services\.ai\.azure\.com|cognitiveservices\.azure\.com|inference\.ai\.azure\.com|models\.ai\.azure\.com'
    $quotaPolicy = 'llm-token-limit|azure-openai-token-limit'
    $metricPolicy = 'llm-emit-token-metric|azure-openai-emit-token-metric'
    $safetyPolicy = 'llm-content-safety'

    $subs = @(Invoke-AgafArmRequest -Uri 'subscriptions?api-version=2022-12-01' | Where-Object { $_.state -eq 'Enabled' } | Select-Object -First 50)
    $gateways = [System.Collections.Generic.List[object]]::new()
    $exposed = [System.Collections.Generic.List[string]]::new()
    $modelAccounts = 0

    foreach ($sub in $subs) {
        # Model resources that can be reached without the gateway
        try {
            foreach ($acc in (Invoke-AgafArmRequest -Uri "subscriptions/$($sub.subscriptionId)/providers/Microsoft.CognitiveServices/accounts?api-version=2023-05-01")) {
                if ($acc.kind -notin 'OpenAI', 'AIServices') { continue }
                $modelAccounts++
                $p = $acc.properties
                $public = (Get-AgafProperty $p 'publicNetworkAccess') -ne 'Disabled'
                $keys = -not [bool](Get-AgafProperty $p 'disableLocalAuth')
                if ($public -and $keys) { $exposed.Add("$($acc.name) (public access on, API keys enabled)") }
            }
        }
        catch { Write-Verbose "Cognitive Services in $($sub.displayName): $($_.Exception.Message)" }

        # API Management instances
        try { $services = @(Invoke-AgafArmRequest -Uri "subscriptions/$($sub.subscriptionId)/providers/Microsoft.ApiManagement/service?api-version=2022-08-01") }
        catch { Write-Verbose "API Management in $($sub.displayName): $($_.Exception.Message)"; continue }

        foreach ($svc in $services) {
            $globalXml = ''
            try { $globalXml = [string](Get-AgafProperty (Invoke-AgafArmRequest -Uri "$($svc.id)/policies/policy?api-version=2022-08-01&format=rawxml" -Single).properties 'value') } catch { }
            $aiApis = [System.Collections.Generic.List[object]]::new()
            foreach ($api in (Invoke-AgafArmRequest -Uri "$($svc.id)/apis?api-version=2022-08-01" | Select-Object -First 200)) {
                $props = $api.properties
                $url = [string](Get-AgafProperty $props 'serviceUrl')
                $type = [string](Get-AgafProperty $props 'type')
                $isLlm = $url -match $modelHost
                $isMcp = ($type -match 'mcp') -or ($api.name -match 'mcp') -or ([string](Get-AgafProperty $props 'path') -match 'mcp')
                if (-not ($isLlm -or $isMcp)) { continue }
                $xml = ''
                try { $xml = [string](Get-AgafProperty (Invoke-AgafArmRequest -Uri "$($api.id)/policies/policy?api-version=2022-08-01&format=rawxml" -Single).properties 'value') } catch { }
                $all = "$globalXml`n$xml"
                $aiApis.Add([pscustomobject]@{
                        Name   = [string](Get-AgafProperty $props 'displayName')
                        Kind   = if ($isMcp) { 'MCP' } else { 'Model' }
                        Quota  = $all -match $quotaPolicy
                        Metric = $all -match $metricPolicy
                        Safety = $all -match $safetyPolicy
                    })
            }
            if ($aiApis.Count) {
                $gateways.Add([pscustomobject]@{ Name = $svc.name; Subscription = $sub.displayName; Apis = $aiApis.ToArray() })
            }
        }
    }
    $inv = [pscustomobject]@{
        Subscriptions = $subs.Count
        Gateways      = $gateways.ToArray()
        ModelAccounts = $modelAccounts
        Exposed       = $exposed.ToArray()
    }
    $script:AgafCache['aiGateway'] = $inv
    $inv
}

function Test-AgafNET06 {
    # NET-06 Model and MCP traffic goes through an AI gateway
    if (-not $script:AgafConnection.Azure) {
        return New-AgafResult -Id 'NET-06' -Status 'skipped' -Detail 'Not checked. Run Connect-AgafAssessment -IncludeAzure to look for an AI gateway in Azure API Management.'
    }
    $inv = Get-AgafAiGatewayInventory
    $apis = @($inv.Gateways | ForEach-Object { $_.Apis })
    if (-not $inv.Gateways.Count) {
        return New-AgafResult -Id 'NET-06' -Status 'fail' -Detail ("No Azure API Management instance exposes model or MCP APIs in $($inv.Subscriptions) subscription(s). $($inv.ModelAccounts) Azure OpenAI / Foundry resource(s) are called directly." +
            "`nIf you use another gateway (LiteLLM, Kong, a cloud gateway), set this control manually.")
    }
    $lines = $inv.Gateways | ForEach-Object { "$($_.Name) ($($_.Subscription)): $(@($_.Apis | Where-Object Kind -eq 'Model').Count) model API(s), $(@($_.Apis | Where-Object Kind -eq 'MCP').Count) MCP API(s)" }
    $detail = "AI gateway(s) found:`n" + (Format-AgafList $lines)
    $detail += "`nToken metrics on $(@($apis | Where-Object Metric).Count) of $($apis.Count) AI APIs; content safety on $(@($apis | Where-Object Safety).Count)."
    if ($inv.Exposed.Count) {
        $detail += "`nModel resources still reachable without the gateway:`n" + (Format-AgafList $inv.Exposed)
        $detail += "`nDisable public access or local API keys so agents must go through the gateway."
        return New-AgafResult -Id 'NET-06' -Status 'partial' -Detail $detail
    }
    New-AgafResult -Id 'NET-06' -Status 'pass' -Detail ($detail + "`nNo model resource is reachable with public access and API keys.")
}

function Test-AgafCST06 {
    # CST-06 Token quotas enforced at the AI gateway
    if (-not $script:AgafConnection.Azure) {
        return New-AgafResult -Id 'CST-06' -Status 'skipped' -Detail 'Not checked. Run Connect-AgafAssessment -IncludeAzure to read AI gateway policies.'
    }
    $inv = Get-AgafAiGatewayInventory
    $models = @($inv.Gateways | ForEach-Object { $_.Apis } | Where-Object Kind -eq 'Model')
    if (-not $models.Count) {
        return New-AgafResult -Id 'CST-06' -Status 'fail' -Detail 'No model API behind an Azure API Management gateway, so no token quota can be enforced there. If you use another gateway, set this control manually.'
    }
    $withQuota = @($models | Where-Object Quota)
    $status = if ($withQuota.Count -eq $models.Count) { 'pass' } elseif ($withQuota.Count) { 'partial' } else { 'fail' }
    $missing = $models | Where-Object { -not $_.Quota } | ForEach-Object { $_.Name }
    $detail = "$($withQuota.Count) of $($models.Count) model APIs enforce a token limit (llm-token-limit or azure-openai-token-limit, at API or global level)."
    if ($missing) { $detail += "`nNo token limit:`n" + (Format-AgafList $missing) }
    $detail += "`nCheck that the limit key identifies the agent or team (subscription key, client ID or a header)."
    New-AgafResult -Id 'CST-06' -Status $status -Detail $detail
}
