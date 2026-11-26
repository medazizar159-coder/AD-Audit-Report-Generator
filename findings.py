"""Rule engine: turns collected AD metrics into prioritized findings and a 0-100 health score."""
from dataclasses import dataclass

WEIGHTS = {"High": 15, "Medium": 7, "Low": 3}


@dataclass(frozen=True)
class Finding:
    severity: str
    title: str
    detail: str
    recommendation: str


def evaluate(m: dict) -> list:
    f = []
    if m.get("dc_count", 1) < 2:
        f.append(Finding("High", "Single point of failure",
                         "Only one domain controller exists.",
                         "Add a second DC (can be a VM) and verify replication with repadmin."))
    if not m.get("complexity_enabled", True):
        f.append(Finding("High", "Password complexity disabled",
                         "The default domain policy does not enforce complexity.",
                         "Enable complexity and use Fine-Grained Password Policies for privileged accounts."))
    if m.get("lockout_threshold", 1) == 0:
        f.append(Finding("High", "No account lockout",
                         "Accounts are never locked after failed logons.",
                         "Set a lockout threshold (e.g. 5 attempts) and a reasonable observation window."))
    age = m.get("backup_age_days")
    if age is None or age > 35:
        f.append(Finding("High", "Backup missing or outdated",
                         "No successful System State backup in the last 35 days." if age is not None
                         else "No successful System State backup was found.",
                         "Schedule automated System State backups and monitor them."))
    if m.get("min_password_length", 12) < 12:
        f.append(Finding("Medium", "Short minimum password length",
                         f"Minimum length is {m.get('min_password_length')}.",
                         "Move to 12+ characters or passphrases (NIST/ANSSI guidance)."))
    if m.get("never_expire_count", 0) > 0:
        f.append(Finding("Medium", "Accounts with non-expiring passwords",
                         f"{m['never_expire_count']} enabled account(s).",
                         "Restrict to service accounts; migrate those to gMSA where possible."))
    if m.get("stale_accounts_90d", 0) > 0:
        f.append(Finding("Medium", "Stale accounts",
                         f"{m['stale_accounts_90d']} enabled account(s) with no logon for 90+ days.",
                         "Disable, then delete after a retention period."))
    if m.get("domain_admins", 0) > 5:
        f.append(Finding("Medium", "Too many Domain Admins",
                         f"{m['domain_admins']} members.", "Apply least privilege; use delegated admin groups."))
    if m.get("eol_os_count", 0) > 0:
        f.append(Finding("Medium", "End-of-life operating systems",
                         f"{m['eol_os_count']} machine(s) run an unsupported OS (e.g. Server 2012 R2).",
                         "Plan an upgrade path; isolate machines that cannot be upgraded."))
    if not m.get("backup_offhost", False):
        f.append(Finding("Medium", "Backups not copied off-host",
                         "Backups live on the same machine/site.",
                         "Copy backups to a separate host or offline media (3-2-1 rule)."))
    order = {"High": 0, "Medium": 1, "Low": 2}
    return sorted(f, key=lambda x: order[x.severity])


def score(findings: list) -> int:
    return max(0, 100 - sum(WEIGHTS[x.severity] for x in findings))
