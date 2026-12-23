from vulnprio.inputs import load, parse_csv, parse_text

NESSUS = """Plugin ID,CVE,CVSS v2.0 Base Score,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name
1,CVE-2021-44228,9.3,10.0,Critical,10.0.0.5,tcp,8080,Log4Shell
1,CVE-2021-44228,9.3,10.0,Critical,10.0.0.6,tcp,8080,Log4Shell
2,,,,None,10.0.0.5,tcp,0,Scan Information
3,"CVE-2022-0778, CVE-2023-0286",5.0,7.5,High,10.0.0.7,tcp,443,OpenSSL
"""


def test_nessus_csv_keeps_hosts_and_prefers_cvss_v3():
    findings = parse_csv(NESSUS)
    assert len(findings) == 4  # linha sem CVE ignorada; linha com 2 CVEs vira 2 achados
    log4j = [f for f in findings if f.cve == "CVE-2021-44228"]
    assert {f.host for f in log4j} == {"10.0.0.5", "10.0.0.6"}
    assert log4j[0].cvss == 10.0
    assert {f.cve for f in findings} >= {"CVE-2022-0778", "CVE-2023-0286"}


def test_free_text_extraction_dedupes_and_normalizes():
    text = "Patch cve-2024-3094 hoje. Ver também CVE-2024-3094 e CVE-2023-38545."
    assert [f.cve for f in parse_text(text)] == ["CVE-2024-3094", "CVE-2023-38545"]


def test_csv_without_cve_column_falls_back_to_text():
    text = "host,observacao\nsrv1,vulneravel a CVE-2020-1472\n"
    assert [f.cve for f in parse_csv(text)] == ["CVE-2020-1472"]


def test_load_detects_format(tmp_path):
    csv_file = tmp_path / "scan.csv"
    csv_file.write_text(NESSUS, encoding="utf-8")
    txt_file = tmp_path / "lista.txt"
    txt_file.write_text("# minhas CVEs\nCVE-2021-3156\n", encoding="utf-8")
    assert len(load(str(csv_file))) == 4
    assert [f.cve for f in load(str(txt_file))] == ["CVE-2021-3156"]
