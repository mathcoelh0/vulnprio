"""Linha de comando."""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from . import __version__
from .engine import run
from .inputs import load, parse_text
from .report import to_csv, to_json, to_markdown
from .scoring import PRIORITIES, Policy
from .sources import SourceError, Sources

EXAMPLES = """
exemplos:
  vulnprio export-nessus.csv                   relatório Markdown na tela
  vulnprio export-nessus.csv -o relatorio.md   salva em arquivo
  vulnprio cves.txt -f csv -o fila.csv         fila para planilha ou tickets
  vulnprio --cve CVE-2021-44228 CVE-2024-3094  consulta rápida
  vulnprio scan.csv --critical-hosts crown-jewels.txt
  vulnprio scan.csv --fail-on P1               para pipelines de CI (sai com código 2)
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vulnprio",
        description="Prioriza vulnerabilidades por risco real: CISA KEV + FIRST EPSS + CVSS (NVD).",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "inputs",
        nargs="*",
        help="CSV de scanner (Nessus etc.) ou qualquer arquivo com CVEs; '-' lê da entrada padrão",
    )
    p.add_argument("--cve", nargs="+", default=[], metavar="CVE", help="CVEs informadas direto na linha de comando")
    p.add_argument("-f", "--format", choices=("md", "csv", "json"), default="md", help="formato de saída (padrão: md)")
    p.add_argument("-o", "--output", help="arquivo de saída (padrão: tela)")
    p.add_argument("--critical-hosts", metavar="ARQUIVO", help="lista de hosts críticos, um por linha: sobem um nível")
    p.add_argument("--no-nvd", action="store_true", help="não consulta o NVD (usa o CVSS do scanner, mais rápido)")
    p.add_argument("--offline", metavar="PASTA", help="usa kev.json, epss.json e nvd.json locais em vez da internet")
    p.add_argument("--refresh", action="store_true", help="ignora o cache local")
    p.add_argument("--epss-high", type=float, default=0.10, help="EPSS que leva a P2 (padrão 0.10)")
    p.add_argument("--epss-low", type=float, default=0.01, help="EPSS que leva a P3 (padrão 0.01)")
    p.add_argument("--fail-on", choices=PRIORITIES, help="sai com código 2 se houver algo nesta prioridade ou acima")
    p.add_argument("--today", help=argparse.SUPPRESS)  # fixa a data (testes e exemplos reproduzíveis)
    p.add_argument("--version", action="version", version=f"vulnprio {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    findings = []
    for path in args.inputs:
        try:
            findings.extend(load(path))
        except OSError as exc:
            print(f"vulnprio: não consegui ler {path}: {exc}", file=sys.stderr)
            return 1
    if args.cve:
        findings.extend(parse_text(" ".join(args.cve)))
    if not findings:
        print("vulnprio: nenhuma CVE encontrada na entrada. Use --help para ver exemplos.", file=sys.stderr)
        return 1

    critical = set()
    if args.critical_hosts:
        text = Path(args.critical_hosts).read_text(encoding="utf-8")
        critical = {line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")}

    today = date.fromisoformat(args.today) if args.today else date.today()
    policy = Policy(epss_high=args.epss_high, epss_low=args.epss_low)
    sources = Sources(
        offline_dir=Path(args.offline) if args.offline else None,
        refresh=args.refresh,
    )

    try:
        vulns = run(findings, sources, policy, use_nvd=not args.no_nvd, critical_hosts=critical, today=today)
    except SourceError as exc:
        print(f"vulnprio: {exc}", file=sys.stderr)
        return 1

    if args.format == "md":
        text = to_markdown(vulns, policy, sources.provenance, today)
    elif args.format == "csv":
        text = to_csv(vulns)
    else:
        text = to_json(vulns, policy, sources.provenance, today)

    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        counts = ", ".join(f"{p}: {sum(1 for v in vulns if v.priority == p)}" for p in PRIORITIES)
        print(f"vulnprio: {len(vulns)} CVEs priorizadas ({counts}) -> {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")

    if args.fail_on:
        limit = PRIORITIES.index(args.fail_on)
        if any(PRIORITIES.index(v.priority) <= limit for v in vulns):
            return 2
    return 0
