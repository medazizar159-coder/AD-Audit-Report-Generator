import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from findings import evaluate, score  # noqa: E402

HEALTHY = {"dc_count": 2, "min_password_length": 14, "complexity_enabled": True, "lockout_threshold": 5,
           "never_expire_count": 0, "stale_accounts_90d": 0, "domain_admins": 3, "eol_os_count": 0,
           "backup_age_days": 3, "backup_offhost": True}


def test_healthy_domain_has_no_findings():
    assert evaluate(HEALTHY) == []
    assert score([]) == 100


def test_single_dc_is_high():
    f = evaluate({**HEALTHY, "dc_count": 1})
    assert f[0].severity == "High" and "single" in f[0].title.lower()


def test_missing_backup_is_high():
    assert any(x.title.startswith("Backup missing") for x in evaluate({**HEALTHY, "backup_age_days": None}))


def test_score_never_negative():
    bad = {"dc_count": 1, "complexity_enabled": False, "lockout_threshold": 0, "backup_age_days": None,
           "min_password_length": 4, "never_expire_count": 9, "stale_accounts_90d": 9, "domain_admins": 20,
           "eol_os_count": 5, "backup_offhost": False}
    assert score(evaluate(bad)) == 0
