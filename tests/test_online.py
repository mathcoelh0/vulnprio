"""Modo online com as APIs simuladas: fallback do KEV, lotes do EPSS, cache e NVD."""

from urllib.parse import parse_qs, urlparse

import pytest

from vulnprio import sources as src
from vulnprio.sources import KEV_URLS, SourceError, Sources

KEV_PAYLOAD = {
    "catalogVersion": "2026.12.23",
    "count": 1,
    "vulnerabilities": [
        {
            "cveID": "CVE-2020-1472",
            "vendorProject": "Microsoft",
            "product": "Netlogon",
            "vulnerabilityName": "Netlogon Privilege Escalation",
            "dateAdded": "2021-11-03",
            "dueDate": "2021-11-17",
            "knownRansomwareCampaignUse": "Known",
            "requiredAction": "Apply updates per vendor instructions.",
            "cwes": ["CWE-330"],
        }
    ],
}


@pytest.fixture
def online(tmp_path, monkeypatch):
    monkeypatch.setattr(src.time, "sleep", lambda _s: None)
    return Sources(cache_dir=tmp_path / "cache", nvd_api_key=None)


def test_kev_falls_back_to_github_mirror_and_caches(online, monkeypatch):
    calls = []

    def fake_get(url, headers=None, retries=3):
        calls.append(url)
        if url == KEV_URLS[0]:
            raise SourceError("403")
        return KEV_PAYLOAD

    monkeypatch.setattr(src, "http_get_json", fake_get)
    kev = online.kev()
    assert calls == list(KEV_URLS)
    assert kev["CVE-2020-1472"].ransomware is True
    assert "raw.githubusercontent.com" in online.provenance["kev"]

    calls.clear()
    online.kev()  # segunda vez vem do cache
    assert calls == []


def test_kev_unavailable_raises(online, monkeypatch):
    def fail(url, headers=None, retries=3):
        raise SourceError("fora do ar")

    monkeypatch.setattr(src, "http_get_json", fail)
    with pytest.raises(SourceError):
        online.kev()


def test_epss_is_queried_in_batches_of_100(online, monkeypatch):
    cves = [f"CVE-2099-{n:04d}" for n in range(150)]
    batches = []

    def fake_get(url, headers=None, retries=3):
        asked = parse_qs(urlparse(url).query)["cve"][0].split(",")
        batches.append(len(asked))
        return {"data": [{"cve": c, "epss": "0.01", "percentile": "0.5", "date": "2026-12-23"} for c in asked]}

    monkeypatch.setattr(src, "http_get_json", fake_get)
    scores = online.epss(cves)
    assert batches == [100, 50]
    assert len(scores) == 150 and scores["CVE-2099-0000"] == (0.01, 0.5)


def test_nvd_sends_api_key_header_and_reads_vendor_score(tmp_path, monkeypatch):
    monkeypatch.setattr(src.time, "sleep", lambda _s: None)
    seen_headers = []

    def fake_get(url, headers=None, retries=3):
        seen_headers.append(headers)
        return {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2099-0003",
                        "metrics": {
                            "cvssMetricV31": [
                                {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"baseScore": 5.5}},
                                {
                                    "source": "cna@exemplo.com",
                                    "type": "Secondary",
                                    "cvssData": {"baseScore": 10.0},
                                },
                            ]
                        },
                    }
                }
            ]
        }

    monkeypatch.setattr(src, "http_get_json", fake_get)
    sources = Sources(cache_dir=tmp_path / "cache", nvd_api_key="chave-teste")
    entry = sources.nvd(["CVE-2099-0003"])["CVE-2099-0003"]
    assert seen_headers == [{"apiKey": "chave-teste"}]
    assert entry.cvss == 5.5 and entry.cvss_cna == 10.0


def test_nvd_failure_for_one_cve_does_not_stop_the_rest(online, monkeypatch):
    def fake_get(url, headers=None, retries=3):
        if "CVE-2099-0001" in url:
            raise SourceError("timeout")
        return {"vulnerabilities": [{"cve": {"id": "CVE-2099-0002", "metrics": {}}}]}

    monkeypatch.setattr(src, "http_get_json", fake_get)
    out = online.nvd(["CVE-2099-0001", "CVE-2099-0002"])
    assert list(out) == ["CVE-2099-0002"]
