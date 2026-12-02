# Agent Governance Assessment (AGAF)

**Find out how well your AI agents are governed, whatever built them, and where to put your effort next.**

AGAF is a community assessment in the spirit of the Microsoft Zero Trust Assessment, focused on AI agents.
It covers four agent sources and eight pillars:

| Source | Built by |
| --- | --- |
| S1 · Copilot Studio | Business teams |
| S2 · Microsoft Foundry | Developers |
| S3 · Third party & other clouds | AWS, GCP, SaaS vendors |
| S4 · Local agents | Shadow AI on endpoints |

Pillars: Inventory · Identity · Access · Guardrails · Network · Data · Detection · Cost.

Guiding principle: **one identity per agent, one owner per agent, a risk score that drives access.**

**Live demo with sample data:** `https://BrahAgou.github.io/agent-governance-assessment/`

## What you get

- **A PowerShell module** that reads your tenant (read-only) and checks 16 controls automatically.
- **An interactive HTML report** with your results embedded:
  - Overview: overall score (the weakest source), maturity level, radar per pillar, pillar × source coverage matrix, and a "Where to focus next" list ranked by risk and effort.
  - Controls: all 48 controls with filters (pillar, source, status, risk, level, automated or manual, GA or preview). Select a control to record results, owner and notes.
  - Roadmap: four milestones (Visibility, Control, Adaptive, Optimized) on a timeline, the list of **what is left, ranked by priority** (risk, then milestone, then effort), a meeting cadence and a **one-click meeting brief** in Markdown.
  - **Steering deck**: one click generates a PowerPoint (.pptx) with where you stand, what is left by priority, the timeline, the current milestone, and decisions and next steps.
  - **Licences**: each control shows the licences it needs (Entra ID P1/P2, Agent 365, Entra Internet Access, Defender for Endpoint P2, Purview Suite, Azure consumption…). Tick what you own, or use a quick set (M365 E3, E5, E5 + Agent 365, E7): controls that need a missing licence are flagged, filterable, and listed in the brief and the deck.
  - **English and French**: switch language from the top bar. The brief and the deck follow the selected language.
  - Gaps & prerequisites: pairs with no native control and their compensating controls.
  - Import & export: JSON and CSV.

## Quick start

Requirements: PowerShell 7, an account with **Global Reader** (or equivalent read roles).

```powershell
# 1. Install the Microsoft Graph authentication module (used to sign in and call Graph).
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser

# 2. Get the code. Downloads this repository into a local folder.
git clone https://github.com/BrahAgou/agent-governance-assessment.git

# 3. Load the module into your PowerShell session.
Import-Module ./agent-governance-assessment/src/AgentGovernanceAssessment

# 4. Sign in with read-only permissions. A browser window opens for consent.
Connect-AgafAssessment

# 5. Run the checks. Writes a JSON file and an HTML report, then opens the report.
Invoke-AgafAssessment
```

### Optional services

Five checks need more than Microsoft Graph. Add the switches you need:

```powershell
# AUD-01 unified audit log and DAT-01 DLP for Copilot need ExchangeOnlineManagement.
Install-Module ExchangeOnlineManagement -Scope CurrentUser

# DET-01 Entra diagnostic settings and NET-06 / CST-06 AI gateway need Az.Accounts
# and the Reader role on the Azure subscriptions to scan.
Install-Module Az.Accounts -Scope CurrentUser

# Sign in to Graph, Exchange Online, Purview and Azure in one go.
Connect-AgafAssessment -IncludeExchange -IncludePurview -IncludeAzure
```

### Why separate PowerShell processes?

`ExchangeOnlineManagement`, `Az.Accounts` and `Microsoft.Graph.Authentication` ship different versions of the same .NET assemblies (MSAL, Azure.Identity, PackageManagement…), and a .NET assembly can only be loaded once per process. Loaded together, the second module fails with errors such as *Assembly with same name is already loaded* or *RefreshCacheAsync … does not have an implementation*.

So Microsoft Graph stays in your session, and the module runs the other services in **separate, clean PowerShell processes** (`-NoProfile`), sharing your console so sign-in works as usual:

- `-IncludeExchange` / `-IncludePurview`: one child process signs in, reads the audit configuration (AUD-01) and the DLP policies (DAT-01), signs out and exits. The checks use what it read.
- `-IncludeAzure`: a child process signs in with Az.Accounts and returns an Azure Resource Manager token, kept in memory only. Az keeps its sign-in in your profile, so a new token after expiry needs no prompt.

Whatever your profile or window has already loaded cannot interfere.

### Useful commands

```powershell
# List the 48 controls and see which ones are automated.
Get-AgafControl | Format-Table Id, Pillar, Level, Automated, Title

# Label the report for a subsidiary and keep manual results from a previous run.
Invoke-AgafAssessment -Organization 'Contoso France' -PreviousResults .\agaf-contoso-france.json

# Sign out of every service.
Disconnect-AgafAssessment
```

## Permissions

The module only **reads**. It never changes configuration and sends nothing outside your machine.

| Scope (delegated) | Used for |
| --- | --- |
| Directory.Read.All | Tenant details |
| Application.Read.All | Agent identities, blueprints, permissions (IDN-01, IDN-03, IDN-04, IDN-05, ACC-04) |
| Policy.Read.All | Conditional Access, consent settings (ACC-01, ACC-02, ACC-03, ACC-05) |
| AuditLog.Read.All | Service principal sign-in activity (INV-06) |
| IdentityRiskyServicePrincipal.Read.All | Risky agents (DET-02) |
| NetworkAccess.Read.All | Global Secure Access profiles (NET-01) |

With `-IncludeAzure`, the module also reads Azure Resource Manager with your Azure role (Reader is enough): Entra diagnostic settings (DET-01), API Management APIs and policies, Azure OpenAI and Foundry resources (NET-06, CST-06).

## Automated checks

| Control | What is checked |
| --- | --- |
| INV-06 | Agent identities with no sign-in for 90 days |
| IDN-01 | Number of Entra agent identities |
| IDN-03 | Agent identities linked to a blueprint |
| IDN-04 | Client secrets on agent identity blueprints |
| IDN-05 | Sponsor coverage of agent identities |
| ACC-01 | Conditional Access policies targeting agents, with a block grant |
| ACC-02 | Baseline user policies that also apply to on-behalf-of agents |
| ACC-03 | Agent risk condition in Conditional Access (preview) |
| ACC-04 | Broad Microsoft Graph permissions on agent identities |
| ACC-05 | User consent disabled and admin consent workflow enabled |
| NET-01 | Global Secure Access internet profile |
| NET-06 | AI gateway (Azure API Management) in front of model and MCP APIs; model resources still reachable directly (optional, Azure) |
| DAT-01 | DLP policies for Copilot and agents (optional, Purview) |
| DET-01 | Entra logs exported to a SIEM (optional, Azure) |
| DET-02 | Agents at risk and triage delay |
| CST-06 | Token limit policies on model APIs at the gateway (optional, Azure) |
| AUD-01 | Unified audit log (optional, Exchange Online) |

Results: **Passed**, **Partial**, **Failed**, **Investigate** (data found, human judgment needed) or **Not assessed**. The 32 manual controls are completed in the report.

## Scoring

- Passed = 1, Partial = 0.5, Failed = 0. Investigate, N/A and Not assessed are excluded.
- Pillar score = points / possible × 100, per source.
- Source score = average of its pillar scores.
- **Overall score = the lowest source score.** Governance is only as strong as its weakest agent source.
- Maturity levels: 0 Unaware · 1 Visible · 2 Controlled · 3 Adaptive · 4 Optimized. A level is reached when every control of that level and below passes. Missing cross-cutting prerequisites (Agent 365 registry, Dynamic Agent Risk, audit) cap the level.

## Preview features

Some controls depend on capabilities in public or private preview as of Microsoft Ignite 2026 (November 2026): Dynamic Agent Risk, MCP firewall, Agent ID for local agents, local agent governance, risk-based Conditional Access for agents, Agent 365 Cost Management, Action Center. They carry a **PREVIEW** tag in the report. Graph endpoints for agents evolve quickly: if a check returns *Investigate* with an API error, please open an issue.

## Licences

The module pre-fills the Licences view from the tenant's subscribed SKUs (`v1.0/subscribedSkus`, best effort). Azure consumption and Microsoft Sentinel cannot be detected and stay unticked.

Key rules as published by Microsoft in November 2026:

- Entra Agent ID itself is available to every Entra tenant.
- Conditional Access for agents needs Microsoft Agent 365 with at least Entra ID P1 or Microsoft 365 E3, or Microsoft 365 E7.
- ID Protection for agents needs Entra ID P2 during preview.
- Local agent discovery needs Defender for Endpoint Plan 2; runtime protection is also licensed through Microsoft 365 E5, Agent 365 or E7.
- Agent 365 is a per-user add-on; its prerequisite is Microsoft 365 E5, E3 with the Defender and Purview suites, or Business Premium. Microsoft 365 E7 includes Microsoft 365 E5, Microsoft 365 Copilot, Entra Suite and Agent 365.

Check your own agreement: bundles change, and preview features can change licence before general availability.

## Priority order

What is left is ranked by a priority score: risk weighs most (High 30, Medium 20, Low 10), then earlier milestones (+3 per level below 5), then lower effort, then failed before partial or not assessed. The same order drives the report, the brief, the CSV export and the deck.

## Security and data handling

Nothing leaves your device: there is no server, and neither GitHub nor the author receives results.

| Data | Where it lives | Protection |
| --- | --- | --- |
| Tenant results collected by the module | `AgafReport-<date>/` on your disk (JSON + HTML) | Clear text by default; `-ProtectReport` encrypts both with a passphrase (AES-256-GCM, key from PBKDF2-SHA256, 310,000 iterations) |
| Results edited in the report | This browser tab (`sessionStorage`), erased when the tab closes | Opt-in **Remember on this device**: encrypted with a passphrase in `localStorage`, expires after 30 days, never stored in clear |
| Sign-in to Microsoft Graph | PowerShell session memory | Delegated, read-only scopes; gone when the window closes or after `Disconnect-AgafAssessment` |

The report also:

- ships its PowerPoint library next to it (`vendor/`, pptxgenjs 3.12.0, verified against the npm registry, Subresource Integrity on GitHub Pages): no script is loaded from the internet;
- declares a Content Security Policy that forbids any outbound connection (`connect-src 'none'`);
- offers **Erase data from this browser** and **Download encrypted JSON** in Import & export.

```powershell
# Encrypt the report and the JSON file; the passphrase is asked twice and requested when the report opens.
Invoke-AgafAssessment -ProtectReport
```

Treat the report as an audit document: it describes where your agent governance is weak. Do not load real tenant results into the public demo on GitHub Pages.

## Repository layout

```
src/AgentGovernanceAssessment/   PowerShell module
  Public/                        Connect-, Invoke-, Get-, Disconnect- functions
  Checks/                        One function per automated control
  Private/                       Graph helper and utilities
  Assets/controls.json           Control catalog
  Assets/report-template.html    Report (results embedded at run time)
docs/index.html                  Same report with sample data, for GitHub Pages
tests/                           Pester tests
```

To publish the demo: *Settings → Pages → Deploy from branch → main / docs*.

## Contributing

Issues and pull requests are welcome: new automated checks, API fixes, translations. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Disclaimer

Community project, not affiliated with or endorsed by Microsoft. Product names are trademarks of their owners. Use at your own risk; review results before acting on them.

## License

MIT
