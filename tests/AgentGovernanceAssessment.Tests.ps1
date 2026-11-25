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
