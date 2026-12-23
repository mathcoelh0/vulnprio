"""Leitura das entradas: exports CSV de scanners (Nessus e similares) ou qualquer texto com CVEs."""

from __future__ import annotations

import csv
import io
import re
import sys
from pathlib import Path

from .models import Finding

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Nomes de coluna aceitos (comparação sem diferenciar maiúsculas).
COL_CVE = ("cve", "cves", "cve id", "cve_id", "cveid")
COL_HOST = ("host", "ip", "ip address", "asset", "hostname", "dns name", "target")
COL_PORT = ("port", "porta")
COL_NAME = ("name", "plugin name", "title", "vulnerability", "vulnerabilidade")
# Ordem de preferência quando o export traz mais de uma versão de CVSS.
COL_CVSS = (
    "cvss v3.1 base score",
    "cvss v3.0 base score",
    "cvss v3 base score",
    "cvss v4.0 base score",
    "cvss v4 base score",
    "cvss",
    "cvss score",
    "cvss v2.0 base score",
    "cvss v2 base score",
)


def _pick(header_map: dict[str, str], options: tuple[str, ...]) -> str | None:
    for opt in options:
        if opt in header_map:
            return header_map[opt]
    return None


def _to_float(value: str | None) -> float | None:
    if value is None:
        return None
    value = value.strip().replace(",", ".")
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def parse_csv(text: str) -> list[Finding]:
    """Lê um CSV com coluna de CVE (export do Nessus ou genérico)."""
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return []
    header_map = {h.strip().lower(): h for h in reader.fieldnames if h}
    col_cve = _pick(header_map, COL_CVE)
    if col_cve is None:
        # CSV sem coluna de CVE: cai para a extração por texto livre.
        return parse_text(text)
    col_host = _pick(header_map, COL_HOST)
    col_port = _pick(header_map, COL_PORT)
    col_name = _pick(header_map, COL_NAME)
    cvss_cols = [header_map[c] for c in COL_CVSS if c in header_map]

    findings: list[Finding] = []
    for row in reader:
        cves = CVE_RE.findall(row.get(col_cve) or "")
        if not cves:
            continue  # linha informativa sem CVE (ex.: plugins de inventário)
        cvss = None
        for col in cvss_cols:
            cvss = _to_float(row.get(col))
            if cvss is not None:
                break
        for cve in cves:
            findings.append(
                Finding(
                    cve=cve.upper(),
                    host=_cell(row, col_host),
                    port=_cell(row, col_port),
                    name=_cell(row, col_name),
                    cvss=cvss,
                )
            )
    return findings


def _cell(row: dict, col: str | None) -> str | None:
    if col is None:
        return None
    value = (row.get(col) or "").strip()
    return value or None


def parse_text(text: str) -> list[Finding]:
    """Extrai CVEs de qualquer texto (lista, relatório, e-mail, saída de ferramenta)."""
    seen: dict[str, Finding] = {}
    for match in CVE_RE.findall(text):
        cve = match.upper()
        seen.setdefault(cve, Finding(cve=cve))
    return list(seen.values())


def load(path: str) -> list[Finding]:
    """Carrega um arquivo (ou '-' para stdin) e detecta o formato."""
    if path == "-":
        text = sys.stdin.read()
        name = ""
    else:
        p = Path(path)
        text = p.read_text(encoding="utf-8-sig", errors="replace")
        name = p.name.lower()
    first_line = text.splitlines()[0] if text.strip() else ""
    looks_csv = name.endswith(".csv") or ("," in first_line and CVE_RE.search(first_line) is None)
    return parse_csv(text) if looks_csv else parse_text(text)
