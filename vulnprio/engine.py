"""Junta as peças: consolida achados, enriquece com as fontes, classifica e mapeia."""

from __future__ import annotations

from datetime import date

from .compliance import map_controls
from .models import Finding, Vuln
from .scoring import Policy, classify, sort_key
from .sources import SourceError, Sources, log


def consolidate(findings: list[Finding], critical_hosts: set[str] | None = None) -> dict[str, Vuln]:
    critical_hosts = {h.lower() for h in (critical_hosts or set())}
    vulns: dict[str, Vuln] = {}
    for f in findings:
        v = vulns.setdefault(f.cve, Vuln(cve=f.cve))
        if f.host:
            v.hosts.add(f.host)
            if f.host.lower() in critical_hosts:
                v.critical_asset = True
        if f.name:
            v.names.add(f.name)
        if f.cvss is not None and (v.cvss is None or f.cvss > v.cvss):
            v.cvss = f.cvss
            v.cvss_source = "scanner"
    return vulns


def run(
    findings: list[Finding],
    sources: Sources,
    policy: Policy | None = None,
    use_nvd: bool = True,
    critical_hosts: set[str] | None = None,
    today: date | None = None,
) -> list[Vuln]:
    policy = policy or Policy()
    vulns = consolidate(findings, critical_hosts)
    cves = sorted(vulns)

    kev = sources.kev()
    try:
        epss = sources.epss(cves)
    except SourceError as exc:
        # Sem EPSS a priorização ainda funciona (KEV + CVSS); avisa e segue.
        log(f"[vulnprio] aviso: EPSS indisponível, seguindo só com KEV e CVSS ({exc})")
        sources.provenance["epss"] = "FIRST EPSS indisponível nesta execução"
        epss = {}
    nvd = sources.nvd(cves) if use_nvd else {}

    for cve, v in vulns.items():
        v.kev = kev.get(cve)
        if cve in epss:
            v.epss, v.epss_percentile = epss[cve]
        entry = nvd.get(cve)
        if entry is not None:
            if entry.cvss is not None:
                v.cvss = entry.cvss
                v.cvss_version = entry.cvss_version
                v.cvss_source = "NVD"
            v.cvss_cna = entry.cvss_cna
            v.cvss_cna_source = entry.cvss_cna_source
            v.cwes = list(entry.cwes)
            v.description = entry.description
        if not v.cwes and v.kev is not None:
            v.cwes = list(v.kev.cwes)
        classify(v, policy, today)
        v.controls = map_controls(v)

    return sorted(vulns.values(), key=sort_key)
