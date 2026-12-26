from vulnprio.sources import parse_nvd_cve


def test_parse_nvd_prefers_cvss_31_primary_and_filters_cwe():
    cve = {
        "id": "CVE-2099-0001",
        "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": "Example."}],
        "metrics": {
            "cvssMetricV40": [{"type": "Secondary", "cvssData": {"baseScore": 9.3}}],
            "cvssMetricV31": [
                {"type": "Secondary", "cvssData": {"baseScore": 9.8, "vectorString": "B"}},
                {"type": "Primary", "cvssData": {"baseScore": 7.5, "vectorString": "A"}},
            ],
        },
        "weaknesses": [
            {"description": [{"value": "NVD-CWE-noinfo"}, {"value": "CWE-79"}]},
            {"description": [{"value": "CWE-79"}]},
        ],
    }
    entry = parse_nvd_cve(cve)
    assert entry.cvss == 7.5 and entry.cvss_version == "3.1" and entry.cvss_vector == "A"
    assert entry.cwes == ["CWE-79"]
    assert entry.description == "Example."


def test_parse_nvd_falls_back_to_cvss_40():
    entry = parse_nvd_cve({"metrics": {"cvssMetricV40": [{"cvssData": {"baseScore": 8.7}}]}})
    assert entry.cvss == 8.7 and entry.cvss_version == "4.0"


def test_parse_nvd_without_metrics():
    entry = parse_nvd_cve({"id": "CVE-2099-0002"})
    assert entry.cvss is None and entry.cwes == [] and entry.description is None


def test_parse_nvd_keeps_vendor_score_when_it_differs():
    cve = {
        "metrics": {
            "cvssMetricV31": [
                {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"baseScore": 5.5}},
                {"source": "cna@exemplo.com", "type": "Secondary", "cvssData": {"baseScore": 10.0}},
            ]
        }
    }
    entry = parse_nvd_cve(cve)
    assert entry.cvss == 5.5
    assert entry.cvss_cna == 10.0 and entry.cvss_cna_source == "cna@exemplo.com"


def test_parse_nvd_ignores_vendor_score_equal_to_nvd():
    cve = {
        "metrics": {
            "cvssMetricV31": [
                {"type": "Primary", "cvssData": {"baseScore": 9.8}},
                {"type": "Secondary", "cvssData": {"baseScore": 9.8}},
            ]
        }
    }
    assert parse_nvd_cve(cve).cvss_cna is None
