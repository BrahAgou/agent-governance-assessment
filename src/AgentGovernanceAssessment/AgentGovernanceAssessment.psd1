@{
    RootModule           = 'AgentGovernanceAssessment.psm1'
    ModuleVersion        = '1.3.0'
    GUID                 = '6f3c2d4e-8a51-4b7e-9c0d-2a7f5e1b3c90'
    Author               = 'Brahim Agourram'
    CompanyName          = 'Community'
    Copyright            = '(c) Brahim Agourram. MIT License.'
    Description          = 'Agent Governance Assessment Framework (AGAF). Read-only checks of how AI agents are governed in a Microsoft 365 / Entra tenant, whatever their source (Copilot Studio, Microsoft Foundry, third-party platforms, local agents). Produces a JSON result file and an interactive HTML report.'
    PowerShellVersion    = '7.0'
    CompatiblePSEditions = @('Core')
    RequiredModules      = @(
        @{ ModuleName = 'Microsoft.Graph.Authentication'; ModuleVersion = '2.25.0' }
    )
    FunctionsToExport    = @(
        'Connect-AgafAssessment',
        'Invoke-AgafAssessment',
        'Get-AgafControl',
        'Disconnect-AgafAssessment'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    FileList             = @(
        'Assets/controls.json',
        'Assets/report-template.html',
        'Assets/vendor/pptxgen.bundle.js'
    )
    PrivateData          = @{
        PSData = @{
            Tags         = @('AI', 'Agents', 'Governance', 'EntraAgentID', 'Agent365', 'ZeroTrust', 'Security', 'Assessment', 'MicrosoftGraph')
            LicenseUri   = 'https://opensource.org/licenses/MIT'
            ProjectUri   = 'https://github.com/BrahAgou/agent-governance-assessment'
            ReleaseNotes = '1.3.0: security hardening - session-only storage by default, opt-in encrypted storage (AES-256-GCM), -ProtectReport, vendored deck library, Content Security Policy. 1.2.2: Exchange Online, Purview and Azure run in separate clean PowerShell processes (no more assembly conflicts with Microsoft Graph). 1.2.0: licences required per control, Licences view, licence detection from subscribed SKUs. 1.1.0: AI gateway controls NET-06 and CST-06, English/French report, PowerPoint steering deck, priority list. 48 controls, 16 automated checks, HTML report with roadmap and meeting briefs.'
        }
    }
}
