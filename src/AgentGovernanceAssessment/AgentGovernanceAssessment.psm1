#Requires -Version 7.0
Set-StrictMode -Version 3.0

$script:AgafRoot  = $PSScriptRoot
$script:AgafCache = @{}
$script:AgafConnection = [ordered]@{
    Graph    = $false
    Exchange = $false
    Purview  = $false
    Azure    = $false
}

foreach ($folder in 'Private', 'Checks', 'Public') {
    $path = Join-Path $PSScriptRoot $folder
    if (Test-Path $path) {
        Get-ChildItem -Path $path -Filter '*.ps1' -File | Sort-Object Name | ForEach-Object { . $_.FullName }
    }
}

Export-ModuleMember -Function 'Connect-AgafAssessment', 'Invoke-AgafAssessment', 'Get-AgafControl', 'Disconnect-AgafAssessment'
