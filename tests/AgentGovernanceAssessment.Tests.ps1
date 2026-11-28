BeforeAll {
    $moduleRoot = Join-Path $PSScriptRoot '..' 'src' 'AgentGovernanceAssessment'
    $catalog = (Get-Content -Raw (Join-Path $moduleRoot 'Assets' 'controls.json') | ConvertFrom-Json).controls
    $template = Get-Content -Raw (Join-Path $moduleRoot 'Assets' 'report-template.html')
    $manifest = Test-ModuleManifest (Join-Path $moduleRoot 'AgentGovernanceAssessment.psd1')
}

Describe 'Catalog' {
    It 'has 48 controls with unique IDs' {
        $catalog.Count | Should -Be 48
        ($catalog.id | Sort-Object -Unique).Count | Should -Be 48
    }
    It 'lists licences for every control' {
        $catalog | ForEach-Object { @($_.licences).Count | Should -BeGreaterThan 0 }
    }
    It 'uses known pillars, levels and sources' {
        $catalog.pillar | Sort-Object -Unique | Should -Be @('Access', 'Cost', 'Data', 'Detection', 'Guardrails', 'Identity', 'Inventory', 'Network')
        $catalog | ForEach-Object { $_.level | Should -BeIn 1, 2, 3, 4 }
        $catalog | ForEach-Object { $_.sources | ForEach-Object { $_ | Should -BeIn 'S1', 'S2', 'S3', 'S4' } }
    }
}

Describe 'Report template' {
    It 'contains the data placeholder' { $template | Should -Match '__AGAF_DATA__' }
    It 'lists every catalog control' { foreach ($c in $catalog) { $template | Should -Match ([regex]::Escape("['$($c.id)'")) } }
    It 'has a French translation for every control' { foreach ($c in $catalog) { $template | Should -Match ([regex]::Escape("'$($c.id)':[")) } }
}

Describe 'Module' {
    It 'has a valid manifest' { $manifest.Name | Should -Be 'AgentGovernanceAssessment' }
    It 'exports the public functions' {
        $manifest.ExportedFunctions.Keys | Should -Contain 'Invoke-AgafAssessment'
        $manifest.ExportedFunctions.Keys | Should -Contain 'Connect-AgafAssessment'
    }
}

Describe 'Isolation of Exchange Online, Purview and Azure' {
    BeforeAll {
        . (Join-Path $moduleRoot 'Private' 'Helpers.ps1')
        . (Join-Path $moduleRoot 'Private' 'Isolation.ps1')
        . (Join-Path $moduleRoot 'Checks' 'Platform.ps1')
        $script:AgafCache = @{}
        $script:AgafConnection = @{ Graph = $true; Exchange = $true; Purview = $true; Azure = $false }
    }
    It 'runs a script in another process and returns its output' {
        $r = Invoke-AgafIsolated -Script '[ordered]@{ pid = $PID; who = $AgafArgs.name }' -Arguments @{ name = "O'Brien" }
        $r.pid | Should -Not -Be $PID
        $r.who | Should -Be "O'Brien"
    }
    It 'propagates errors from the child process' {
        { Invoke-AgafIsolated -Script 'throw "boom"' } | Should -Throw '*boom*'
    }
    It 'checks AUD-01 and DAT-01 from the data read at connection time' {
        $script:AgafIsolated['exchange'] = [pscustomobject]@{
            audit = [pscustomobject]@{ unifiedAuditLogIngestionEnabled = $true }
            dlp   = @([pscustomobject]@{ name = 'Copilot DLP'; mode = 'Enable'; copilot = $true })
        }
        (Test-AgafAUD01).Status | Should -Be 'pass'
        (Test-AgafDAT01).Status | Should -Be 'pass'
    }
    It 'reuses a valid ARM token without starting a process' {
        $script:AgafIsolated['armToken'] = @{ Token = 'cached'; ExpiresOn = (Get-Date).ToUniversalTime().AddMinutes(30) }
        Get-AgafArmToken -TenantId 'x' | Should -Be 'cached'
    }
}
