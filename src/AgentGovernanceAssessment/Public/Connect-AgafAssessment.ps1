function Connect-AgafAssessment {
    <#
    .SYNOPSIS
        Connects to Microsoft Graph (and optionally Exchange Online, Purview and Azure) with read-only permissions.
    .DESCRIPTION
        Signs in with delegated, read-only scopes. A Global Reader account is enough for the Graph checks.
        Optional switches add services needed by some checks:
          -IncludeExchange : AUD-01 (unified audit log), needs ExchangeOnlineManagement
          -IncludePurview  : DAT-01 (DLP for Copilot), needs ExchangeOnlineManagement
          -IncludeAzure    : DET-01 (Entra diagnostic settings), NET-06 and CST-06 (AI gateway), needs Az.Accounts
                           and the Reader role on the subscriptions to scan
    .EXAMPLE
        Connect-AgafAssessment
    .EXAMPLE
        Connect-AgafAssessment -TenantId contoso.onmicrosoft.com -IncludeExchange -IncludePurview -IncludeAzure
    #>
    [CmdletBinding()]
    param(
        [string]$TenantId,
        [switch]$UseDeviceCode,
        [switch]$IncludeExchange,
        [switch]$IncludePurview,
        [switch]$IncludeAzure
    )
    $scopes = @(
        'Directory.Read.All',
        'Application.Read.All',
        'Policy.Read.All',
        'AuditLog.Read.All',
        'IdentityRiskyServicePrincipal.Read.All',
        'NetworkAccess.Read.All'
    )
    $params = @{ Scopes = $scopes; NoWelcome = $true; ContextScope = 'Process' }
    if ($TenantId) { $params.TenantId = $TenantId }
    if ($UseDeviceCode) { $params.UseDeviceCode = $true }
    Connect-MgGraph @params -ErrorAction Stop
    $script:AgafConnection.Graph = $true
    $script:AgafCache = @{}
    $ctx = Get-MgContext
    Write-Host "Connected to Microsoft Graph as $($ctx.Account) (tenant $($ctx.TenantId))." -ForegroundColor Green

    if ($IncludeExchange -or $IncludePurview) {
        if (-not (Get-Module -ListAvailable ExchangeOnlineManagement)) {
            Write-Warning 'ExchangeOnlineManagement is not installed. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
        }
        else {
            Import-Module ExchangeOnlineManagement -ErrorAction Stop
            $upn = $ctx.Account
            if ($IncludeExchange) {
                Connect-ExchangeOnline -UserPrincipalName $upn -ShowBanner:$false -ErrorAction Stop
                $script:AgafConnection.Exchange = $true
                Write-Host 'Connected to Exchange Online.' -ForegroundColor Green
            }
            if ($IncludePurview) {
                Connect-IPPSSession -UserPrincipalName $upn -ShowBanner:$false -ErrorAction Stop
                $script:AgafConnection.Purview = $true
                Write-Host 'Connected to Security & Compliance (Purview).' -ForegroundColor Green
            }
        }
    }
    if ($IncludeAzure) {
        if (-not (Get-Module -ListAvailable Az.Accounts)) {
            Write-Warning 'Az.Accounts is not installed. Run: Install-Module Az.Accounts -Scope CurrentUser'
        }
        else {
            Import-Module Az.Accounts -ErrorAction Stop
            $azParams = @{ ErrorAction = 'Stop' }
            if ($TenantId) { $azParams.Tenant = $TenantId } else { $azParams.Tenant = $ctx.TenantId }
            if ($UseDeviceCode) { $azParams.UseDeviceAuthentication = $true }
            Connect-AzAccount @azParams | Out-Null
            $script:AgafConnection.Azure = $true
            Write-Host 'Connected to Azure.' -ForegroundColor Green
        }
    }
}

function Disconnect-AgafAssessment {
    <#
    .SYNOPSIS
        Disconnects every session opened by Connect-AgafAssessment.
    #>
    [CmdletBinding()]
    param()
    if ($script:AgafConnection.Graph) { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null }
    if ($script:AgafConnection.Exchange -or $script:AgafConnection.Purview) { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue }
    if ($script:AgafConnection.Azure) { Disconnect-AzAccount -ErrorAction SilentlyContinue | Out-Null }
    foreach ($k in @($script:AgafConnection.Keys)) { $script:AgafConnection[$k] = $false }
    $script:AgafCache = @{}
}
