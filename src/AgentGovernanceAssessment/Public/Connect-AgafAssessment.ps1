function Connect-AgafAssessment {
    <#
    .SYNOPSIS
        Connects to Microsoft Graph (and optionally Exchange Online, Purview and Azure) with read-only permissions.
    .DESCRIPTION
        Signs in with delegated, read-only scopes. A Global Reader account is enough for the Graph checks.
        Microsoft Graph stays in the current session. Exchange Online, Purview and Azure are read in separate,
        clean PowerShell processes, because their modules and the Graph module cannot share a process.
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

    # Exchange Online, Purview and Azure modules cannot share a process with Microsoft Graph (assembly
    # conflicts): they run in separate, clean PowerShell processes. See Private/Isolation.ps1.
    if ($IncludeExchange -or $IncludePurview) {
        if (-not (Get-Module -ListAvailable ExchangeOnlineManagement)) {
            Write-Warning 'ExchangeOnlineManagement is not installed. Run: Install-Module ExchangeOnlineManagement -Scope CurrentUser'
        }
        else {
            Write-Host 'Reading Exchange Online / Purview in a separate PowerShell process (sign-in may be asked again)...' -ForegroundColor Cyan
            try {
                $data = Get-AgafExchangeData -UserPrincipalName $ctx.Account -Exchange:$IncludeExchange -Purview:$IncludePurview -UseDeviceCode:$UseDeviceCode
                $script:AgafIsolated['exchange'] = $data
                if ($IncludeExchange) { $script:AgafConnection.Exchange = $true; Write-Host 'Exchange Online read.' -ForegroundColor Green }
                if ($IncludePurview) { $script:AgafConnection.Purview = $true; Write-Host 'Security & Compliance (Purview) read.' -ForegroundColor Green }
            }
            catch { Write-Warning "Exchange Online / Purview not read: $($_.Exception.Message)" }
        }
    }
    if ($IncludeAzure) {
        if (-not (Get-Module -ListAvailable Az.Accounts)) {
            Write-Warning 'Az.Accounts is not installed. Run: Install-Module Az.Accounts -Scope CurrentUser'
        }
        else {
            Write-Host 'Signing in to Azure in a separate PowerShell process...' -ForegroundColor Cyan
            try {
                $tenant = if ($TenantId) { $TenantId } else { $ctx.TenantId }
                $script:AgafIsolated['azureTenant'] = $tenant
                $script:AgafIsolated['azureDeviceCode'] = [bool]$UseDeviceCode
                $null = Get-AgafArmToken -TenantId $tenant -UseDeviceCode:$UseDeviceCode -ForceSignIn
                $script:AgafConnection.Azure = $true
                Write-Host 'Connected to Azure.' -ForegroundColor Green
            }
            catch { Write-Warning "Azure not connected: $($_.Exception.Message)" }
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
    # Exchange Online and Purview sessions are already closed by their child process
    if ($script:AgafConnection.Azure) {
        try { $null = Invoke-AgafIsolated -Script 'Import-Module Az.Accounts; Disconnect-AzAccount -ErrorAction SilentlyContinue | Out-Null; $true' } catch { }
    }
    $script:AgafIsolated = @{}
    foreach ($k in @($script:AgafConnection.Keys)) { $script:AgafConnection[$k] = $false }
    $script:AgafCache = @{}
}
