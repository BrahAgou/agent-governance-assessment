# ExchangeOnlineManagement, Az.Accounts and Microsoft.Graph.Authentication ship different versions of the
# same .NET assemblies (MSAL, Azure.Identity, PackageManagement...). A .NET assembly is loaded only once per
# process, so whichever module loads second fails ("Assembly with same name is already loaded",
# "RefreshCacheAsync ... does not have an implementation").
# Graph stays in the session. Exchange Online, Purview and Azure run in separate, clean PowerShell
# processes (-NoProfile): they read what the checks need, write it to a temporary file, and exit.

$script:AgafIsolated = @{}

function Invoke-AgafIsolated {
    <#
    .SYNOPSIS
        Runs a script in a separate, clean PowerShell process and returns what it outputs, as objects.
    .DESCRIPTION
        The child process shares the console, so interactive sign-in (browser, device code) works as usual.
        Its output is written as JSON to a temporary file, read back, then deleted.
    .PARAMETER Script
        Script text run in the child process. The values of -Arguments are available in $AgafArgs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Script,
        [hashtable]$Arguments = @{}
    )
    $exe = (Get-Process -Id $PID).Path
    $out = Join-Path ([System.IO.Path]::GetTempPath()) ("agaf-{0}.json" -f [guid]::NewGuid())
    $argsJson = ($Arguments | ConvertTo-Json -Compress -Depth 5) -replace "'", "''"
    $outQ = $out -replace "'", "''"
    $wrapper = @"
`$ErrorActionPreference = 'Stop'
`$AgafArgs = '$argsJson' | ConvertFrom-Json -AsHashtable
try {
    `$data = & { $Script }
    @{ ok = `$true; data = `$data } | ConvertTo-Json -Depth 12 -Compress | Set-Content -LiteralPath '$outQ' -Encoding utf8
}
catch {
    @{ ok = `$false; error = `$_.Exception.Message } | ConvertTo-Json -Compress | Set-Content -LiteralPath '$outQ' -Encoding utf8
    exit 1
}
"@
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($wrapper))
    try {
        & $exe -NoProfile -NoLogo -EncodedCommand $encoded | Out-Host
        if (-not (Test-Path -LiteralPath $out)) { throw "The PowerShell child process returned nothing (exit code $LASTEXITCODE)." }
        $r = Get-Content -Raw -LiteralPath $out | ConvertFrom-Json
        if (-not $r.ok) { throw $r.error }
        return $r.data
    }
    finally {
        Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue
    }
}

function Get-AgafExchangeData {
    <#
    .SYNOPSIS
        Reads, in a separate process, the Exchange Online and Purview data used by AUD-01 and DAT-01.
    #>
    [CmdletBinding()]
    param([string]$UserPrincipalName, [switch]$Exchange, [switch]$Purview, [switch]$UseDeviceCode)
    $code = @'
Import-Module ExchangeOnlineManagement
$p = @{ ShowBanner = $false }
if ($AgafArgs.upn) { $p.UserPrincipalName = $AgafArgs.upn }
$result = [ordered]@{ readAt = (Get-Date).ToUniversalTime().ToString('o') }
if ($AgafArgs.exchange) {
    $e = $p.Clone(); if ($AgafArgs.deviceCode) { $e.Device = $true }
    Connect-ExchangeOnline @e
    $cfg = Get-AdminAuditLogConfig
    $result.audit = [ordered]@{ unifiedAuditLogIngestionEnabled = [bool]$cfg.UnifiedAuditLogIngestionEnabled }
}
if ($AgafArgs.purview) {
    Connect-IPPSSession @p
    $result.dlp = @(Get-DlpCompliancePolicy | ForEach-Object {
        [ordered]@{
            name    = "$($_.Name)"
            mode    = "$($_.Mode)"
            copilot = (($_ | ConvertTo-Json -Depth 4 -Compress -WarningAction SilentlyContinue) -match 'Copilot')
        }
    })
}
Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
$result
'@
    Invoke-AgafIsolated -Script $code -Arguments @{ upn = $UserPrincipalName; exchange = [bool]$Exchange; purview = [bool]$Purview; deviceCode = [bool]$UseDeviceCode }
}

function Get-AgafArmToken {
    <#
    .SYNOPSIS
        Returns an Azure Resource Manager access token, obtained in a separate process with Az.Accounts.
    .DESCRIPTION
        The first call signs in (Connect-AzAccount). Az keeps the context in the user profile, so later calls
        reuse it without a prompt. The token is kept in memory only, until it expires.
    #>
    [CmdletBinding()]
    param([string]$TenantId, [switch]$UseDeviceCode, [switch]$ForceSignIn)
    $cached = $script:AgafIsolated['armToken']
    if (-not $ForceSignIn -and $cached -and $cached.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { return $cached.Token }
    $code = @'
Import-Module Az.Accounts
$ctx = Get-AzContext -ErrorAction SilentlyContinue
$otherTenant = $AgafArgs.tenant -match '^[0-9a-f-]{36}$' -and $ctx -and $ctx.Tenant.Id -ne $AgafArgs.tenant
if ($AgafArgs.force -or -not $ctx -or $otherTenant) {
    $c = @{ ErrorAction = 'Stop' }
    if ($AgafArgs.tenant) { $c.Tenant = $AgafArgs.tenant }
    if ($AgafArgs.deviceCode) { $c.UseDeviceAuthentication = $true }
    Connect-AzAccount @c | Out-Null
}
$t = Get-AzAccessToken -ResourceUrl 'https://management.azure.com'
$plain = if ($t.Token -is [securestring]) { ConvertFrom-SecureString $t.Token -AsPlainText } else { $t.Token }
[ordered]@{ token = $plain; expiresOn = $t.ExpiresOn.UtcDateTime.ToString('o') }
'@
    $r = Invoke-AgafIsolated -Script $code -Arguments @{ tenant = $TenantId; deviceCode = [bool]$UseDeviceCode; force = [bool]$ForceSignIn }
    $script:AgafIsolated['armToken'] = @{ Token = $r.token; ExpiresOn = ([datetime]$r.expiresOn).ToUniversalTime() }
    $r.token
}
