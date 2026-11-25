function Get-AgafLicence {
    <#
    .SYNOPSIS
        Best-effort detection of the licences AGAF controls depend on, from the tenant's subscribed SKUs.
    .DESCRIPTION
        Reads v1.0/subscribedSkus (Directory.Read.All) and matches service plan and SKU names.
        Azure consumption and Microsoft Sentinel cannot be detected this way and stay unticked.
        The result pre-fills the Licences view of the report; the assessor reviews it.
    #>
    [CmdletBinding()]
    param()
    $patterns = [ordered]@{
        P1   = '^AAD_PREMIUM$'
        P2   = '^AAD_PREMIUM_P2$'
        A365 = 'AGENT_?365|M365_E7|MICROSOFT_365_E7'
        IGA  = 'IDENTITY_GOVERNANCE|ENTRA_ID_GOVERNANCE|Entra_Identity_Governance'
        GSA  = 'INTERNET_ACCESS'
        MDE2 = '^WINDEFATP$'
        MDA  = '^ADALLOM_S_STANDALONE$'
        PUR  = '^INSIDER_RISK$|^MICROSOFT_COMMUNICATION_COMPLIANCE$'
        INT  = '^INTUNE_A$'
        PP   = 'COPILOT_STUDIO|POWER_VIRTUAL_AGENTS|CDS_VIRTUAL_AGENT|Microsoft_Copilot_Studio'
    }
    $owned = [ordered]@{}
    $evidence = [System.Collections.Generic.List[string]]::new()
    $skus = @(Invoke-AgafGraphRequest -Uri 'v1.0/subscribedSkus')
    foreach ($sku in $skus) {
        $units = Get-AgafProperty (Get-AgafProperty $sku 'prepaidUnits') 'enabled'
        if (-not $units -or $sku.capabilityStatus -ne 'Enabled') { continue }
        $names = @($sku.skuPartNumber) + @($sku.servicePlans | Where-Object { $_.provisioningStatus -ne 'Disabled' } | ForEach-Object { $_.servicePlanName })
        foreach ($code in $patterns.Keys) {
            if ($names | Where-Object { $_ -match $patterns[$code] }) {
                if (-not $owned.Contains($code)) { $owned[$code] = $true }
                $evidence.Add("${code}: $($sku.skuPartNumber) ($units)")
            }
        }
    }
    [pscustomobject]@{ Owned = $owned; Evidence = @($evidence | Sort-Object -Unique) }
}
