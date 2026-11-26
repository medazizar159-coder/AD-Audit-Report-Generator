# AD-Audit-Report-Generator

![CI](https://github.com/medazizar159-coder/AD-Audit-Report-Generator/actions/workflows/ci.yml/badge.svg)

Audit an Active Directory environment in minutes: a **read-only PowerShell collector** gathers the facts, a **Python rule engine** scores risk, and a **PDF report** presents an executive summary plus 10 detailed sections.

```mermaid
flowchart LR
    AD[(Active Directory)] -->|read-only| C[collect_ad_data.ps1]
    C --> J[ad_data.json]
    J --> F[findings.py: rules + score]
    F --> P[generate_audit_report.py]
    P --> PDF[Audit report PDF]
```

## What the report contains
- **Executive summary**: health score /100, findings by severity, top 3 priorities
- Domain properties, password policy, users per OU (with chart), OU tree, groups, GPOs, DNS, machine inventory, backup status
- **Findings table** with severity, detail and a concrete recommendation

## Checks implemented
Single DC · password complexity · minimum length · account lockout · non-expiring passwords · stale accounts (90 d) · Domain Admins count · end-of-life OS · missing/outdated backup · backups not off-host

## Usage
```powershell
# On a DC or RSAT machine (read-only)
.\collect_ad_data.ps1 -Out ad_data.json -BackupOffHost
```
```bash
pip install -r requirements.txt
python generate_audit_report.py ad_data.json -o report.pdf
python generate_audit_report.py                # demo with sample_data.json (fictitious data)
pytest                                          # unit tests
```

## Design notes
- Collection and analysis are separated: the JSON can be reviewed or anonymized before being shared
- Rules are plain functions in `findings.py`, easy to extend (one `if`, one `Finding`)
- Sample data is fictitious (`contoso.local`)

## Roadmap
HTML output · ADCS/Kerberos checks (krbtgt age, delegation) · diff between two audits · CIS benchmark mapping

## License
MIT
