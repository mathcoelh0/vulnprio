from datetime import date

from vulnprio.compliance import map_controls
from vulnprio.models import KevEntry, Vuln
from vulnprio.scoring import Policy, classify, sort_key

TODAY = date(2026, 12, 23)
POLICY = Policy()


def kev(ransomware=False):
    return KevEntry("2023-03-14", "2023-04-04", ransomware, "Microsoft", "Windows", "x", "Apply updates", [])


def test_kev_is_p1_even_with_low_cvss():
    v = classify(Vuln("CVE-2023-24880", cvss=4.4, epss=0.03, kev=kev(True)), POLICY, TODAY)
    assert v.priority == "P1"
    assert v.due_date == "2026-12-25"
    assert "ransomware" in v.reasons[0]


def test_high_epss_is_p2():
    assert classify(Vuln("CVE-X", cvss=5.0, epss=0.25), POLICY, TODAY).priority == "P2"


def test_critical_cvss_without_exploitation_is_p2():
    v = classify(Vuln("CVE-X", cvss=9.8, epss=0.004), POLICY, TODAY)
    assert v.priority == "P2"
    assert v.sla_days == 7


def test_high_cvss_is_p3_and_low_signal_is_p4():
    assert classify(Vuln("CVE-X", cvss=7.5, epss=0.001), POLICY, TODAY).priority == "P3"
    assert classify(Vuln("CVE-X", cvss=5.0, epss=0.001), POLICY, TODAY).priority == "P4"


def test_epss_low_threshold_is_p3():
    assert classify(Vuln("CVE-X", cvss=5.0, epss=0.02), POLICY, TODAY).priority == "P3"


def test_missing_data_goes_to_manual_review():
    v = classify(Vuln("CVE-X"), POLICY, TODAY)
    assert v.priority == "P3"
    assert "manual" in v.reasons[0]


def test_critical_asset_bumps_one_level_but_not_above_p1():
    assert classify(Vuln("CVE-X", cvss=7.5, critical_asset=True), POLICY, TODAY).priority == "P2"
    assert classify(Vuln("CVE-X", kev=kev(), critical_asset=True), POLICY, TODAY).priority == "P1"


def test_thresholds_are_configurable():
    strict = Policy(epss_high=0.05)
    assert classify(Vuln("CVE-X", cvss=5.0, epss=0.06), strict, TODAY).priority == "P2"


def test_sort_puts_ransomware_first_within_p1():
    a = classify(Vuln("CVE-A", epss=0.9, kev=kev(False)), POLICY, TODAY)
    b = classify(Vuln("CVE-B", epss=0.1, kev=kev(True)), POLICY, TODAY)
    assert [v.cve for v in sorted([a, b], key=sort_key)] == ["CVE-B", "CVE-A"]


def test_compliance_mapping_uses_cwe():
    v = classify(Vuln("CVE-X", cvss=9.8, cwes=["CWE-89", "CWE-798"]), POLICY, TODAY)
    refs = [ref for ref, _ in map_controls(v)]
    assert refs[0] == "A.8.8"
    assert "A.8.28" in refs and "A.5.17" in refs
    assert "LGPD Art. 46" in refs
    assert "LGPD Art. 48" not in refs  # só para exploração ativa


def test_kev_adds_incident_and_lgpd_48():
    v = classify(Vuln("CVE-X", kev=kev()), POLICY, TODAY)
    refs = [ref for ref, _ in map_controls(v)]
    assert "A.5.25" in refs and "LGPD Art. 48" in refs


def test_epss_display_never_rounds_to_100():
    from vulnprio.report import _pct

    assert _pct(0.99954) == "99,9%"
    assert _pct(0.10) == "10,0%"
    assert _pct(None) == "—"


def test_vendor_score_drives_priority_and_flags_divergence():
    v = classify(Vuln("CVE-X", cvss=5.5, cvss_cna=10.0, epss=0.001), POLICY, TODAY)
    assert v.priority == "P2"  # 10.0 do fabricante, não 5.5 da NVD
    assert v.cvss_severity == "Média"  # a faixa exibida continua sendo a da NVD
    assert v.cvss_divergent
    assert "fabricante" in v.reasons[0]


def test_small_vendor_difference_is_not_divergence():
    assert not Vuln("CVE-X", cvss=7.5, cvss_cna=8.1).cvss_divergent
