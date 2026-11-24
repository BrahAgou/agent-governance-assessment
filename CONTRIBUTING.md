# Contributing

Thanks for helping the community govern agents better.

## Add an automated check

1. Pick a manual control in `src/AgentGovernanceAssessment/Assets/controls.json`.
2. Add a function `Test-Agaf<ID>` (for example `Test-AgafGRD02`) in the matching file under `Checks/`.
   - Read-only calls only. Use `Invoke-AgafGraphRequest` for Microsoft Graph.
   - Return `New-AgafResult -Id '<ID>' -Status pass|partial|fail|investigate|skipped -Detail '<what was found>'`.
   - Explain in `Detail` what the assessor should confirm when the result needs judgment.
3. Register it in the `$checks` table of `Public/Invoke-AgafAssessment.ps1`.
4. Set `automated: true` in `controls.json` and the last field to `1` in the `RAW` catalog of `Assets/report-template.html`.
   New controls also need a French title and evidence in the `FR` object of the template.
5. Add any new Graph scope to `Connect-AgafAssessment` and the README permissions table.
6. Run `Invoke-Pester ./tests` and open a pull request.

## Report changes

`Assets/report-template.html` is a single self-contained file. Copy it to `docs/index.html` after editing so the demo stays in sync.

## Reporting API changes

Agent APIs move fast. If a check returns *Investigate* with an API error, open an issue with the error message (remove tenant names and IDs).
