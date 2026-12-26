"""Roda o pipeline completo em modo offline, com o recorte real do KEV em tests/fixtures."""

import json
from datetime import date
from pathlib import Path

from vulnprio.cli import main
from vulnprio.engine import run
from vulnprio.inputs import parse_text
from vulnprio.sources import Sources

FIXTURES = Path(__file__).parent / "fixtures"
CVES = (
    "CVE-2021-44228 CVE-2020-1472 CVE-2024-3094 CVE-2023-38545 CVE-2024-6387 "
    "CVE-2021-3156 CVE-2023-4966 CVE-2022-0778 CVE-2022-41091 CVE-2023-24880"
)


def offline_sources():
    return Sources(offline_dir=FIXTURES, cache_dir=FIXTURES / "nao-usado")


def test_pipeline_puts_exploited_medium_cves_ahead_of_quiet_criticals():
    vulns = run(parse_text(CVES), offline_sources(), today=date(2026, 12, 23))
    order = [v.cve for v in vulns]
    by_cve = {v.cve: v for v in vulns}
    # CVSS 4.4, mas no KEV e usada em ransomware
    assert by_cve["CVE-2023-24880"].priority == "P1"
    # CVSS 9.8, mas sem sinal de exploração
    assert by_cve["CVE-2023-38545"].priority == "P2"
    assert order.index("CVE-2023-24880") < order.index("CVE-2023-38545")
    assert sum(v.kev is not None for v in vulns) == 6


def test_cli_markdown_csv_json_and_fail_on(tmp_path, capsys):
    args = ["--cve", *CVES.split(), "--offline", str(FIXTURES), "--today", "2026-12-23"]

    md = tmp_path / "r.md"
    assert main([*args, "-o", str(md)]) == 0
    text = md.read_text(encoding="utf-8")
    assert "O que o CVSS sozinho não mostraria" in text
    assert "A.8.8" in text and "LGPD Art. 48" in text

    js = tmp_path / "r.json"
    assert main([*args, "-f", "json", "-o", str(js)]) == 0
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["summary"]["by_priority"]["P1"] == 6
    assert data["generated_at"] == "2026-12-23"

    csv_out = tmp_path / "r.csv"
    assert main([*args, "-f", "csv", "-o", str(csv_out)]) == 0
    assert csv_out.read_text(encoding="utf-8").splitlines()[0].startswith("priority,due_date,cve")

    assert main([*args, "-o", str(md), "--fail-on", "P1"]) == 2


def test_cli_without_cves_fails_cleanly(tmp_path):
    empty = tmp_path / "vazio.txt"
    empty.write_text("nada aqui", encoding="utf-8")
    assert main([str(empty), "--offline", str(FIXTURES)]) == 1


def test_report_does_not_claim_epss_when_unavailable(tmp_path):
    import shutil

    offline = tmp_path / "sem-epss"
    offline.mkdir()
    for name in ("kev.json", "nvd.json"):
        shutil.copy(FIXTURES / name, offline / name)
    out = tmp_path / "r.md"
    assert main(["--cve", *CVES.split(), "--offline", str(offline), "--today", "2026-12-23", "-o", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert "fora do KEV)" in text and "EPSS abaixo" not in text


def test_report_flags_cvss_divergence_between_nvd_and_vendor(tmp_path):
    """CVE fictícia: NVD 5.5, fabricante 9.8 -> prioridade pela maior e aviso no relatório."""
    offline = tmp_path / "divergencia"
    offline.mkdir()
    cve = "CVE-2099-0001"
    (offline / "kev.json").write_text(json.dumps({"catalogVersion": "teste", "vulnerabilities": []}))
    (offline / "epss.json").write_text(
        json.dumps({"data": [{"cve": cve, "epss": "0.001", "percentile": "0.1", "date": "2026-12-23"}]})
    )
    metrics = [
        {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"baseScore": 5.5}},
        {"source": "cna@exemplo.com", "type": "Secondary", "cvssData": {"baseScore": 9.8}},
    ]
    (offline / "nvd.json").write_text(
        json.dumps({"vulnerabilities": [{"cve": {"id": cve, "metrics": {"cvssMetricV31": metrics}}}]})
    )
    md = tmp_path / "r.md"
    js = tmp_path / "r.json"
    base = ["--cve", cve, "--offline", str(offline), "--today", "2026-12-23"]
    assert main([*base, "-o", str(md)]) == 0
    assert main([*base, "-f", "json", "-o", str(js)]) == 0
    text = md.read_text(encoding="utf-8")
    assert "5.5 (Média) ⚠ fabricante 9.8" in text
    assert "1** CVE tem notas da NVD e do fabricante em faixas diferentes" in text
    row = json.loads(js.read_text(encoding="utf-8"))["vulnerabilities"][0]
    assert row["priority"] == "P2" and row["cvss_divergent"] is True
