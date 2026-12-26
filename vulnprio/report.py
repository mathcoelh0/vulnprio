"""Saídas: Markdown (para pessoas), CSV (para planilha/ticket) e JSON (para automação)."""

from __future__ import annotations

import csv
import io
import json
from datetime import date

from . import __version__
from .compliance import compliance_summary
from .models import Vuln
from .scoring import PRIORITIES, Policy


def _pct(x: float | None) -> str:
    """Probabilidade em %. Abaixo de 1, nunca arredonda para 100%."""
    if x is None:
        return "—"
    value = min(x * 100, 99.9) if x < 1 else 100.0
    return f"{value:.1f}%".replace(".", ",")


def _pctl(x: float) -> str:
    """Percentil: nunca mostra 100% para quem não é literalmente o topo."""
    value = min(x * 100, 99.9) if x < 1 else 100.0
    return f"{value:.1f}%".replace(".", ",")


def _product(v: Vuln) -> str:
    vendor, product = v.kev.vendor.strip(), v.kev.product.strip()
    return product if product.lower().startswith(vendor.lower()) else f"{vendor} {product}"


def _cvss(v: Vuln) -> str:
    return "—" if v.cvss is None else f"{v.cvss:.1f}"


def _cvss_cell(v: Vuln) -> str:
    cell = f"{_cvss(v)} ({v.cvss_severity})"
    if v.cvss_divergent:
        cell += f" ⚠ fabricante {v.cvss_cna:.1f}"
    return cell


def _md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _short(text: str | None, limit: int = 280) -> str:
    if not text:
        return ""
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def insights(vulns: list[Vuln], policy: Policy) -> dict:
    kev = [v for v in vulns if v.kev]
    kev_below_critical = [v for v in kev if v.cvss is not None and v.cvss < policy.cvss_critical]
    kev_medium_or_low = [v for v in kev if v.cvss is not None and v.cvss < policy.cvss_high]
    critical_quiet = [
        v
        for v in vulns
        if v.cvss_max is not None
        and v.cvss_max >= policy.cvss_critical
        and not v.kev
        and (v.epss is None or v.epss < policy.epss_high)
    ]
    return {
        "total": len(vulns),
        "hosts": len({h for v in vulns for h in v.hosts}),
        "kev": len(kev),
        "ransomware": sum(1 for v in kev if v.kev.ransomware),
        "kev_below_critical": [v.cve for v in kev_below_critical],
        "kev_medium_or_low": [v.cve for v in kev_medium_or_low],
        "critical_without_exploitation": [v.cve for v in critical_quiet],
        "by_priority": {p: sum(1 for v in vulns if v.priority == p) for p in PRIORITIES},
        "has_epss": any(v.epss is not None for v in vulns),
        "cvss_divergent": [v.cve for v in vulns if v.cvss_divergent],
    }


def to_markdown(vulns: list[Vuln], policy: Policy, provenance: dict[str, str], today: date | None = None) -> str:
    today = today or date.today()
    ins = insights(vulns, policy)
    out: list[str] = []
    w = out.append

    w("# Relatório de priorização de vulnerabilidades")
    w("")
    w(f"Gerado em {today.isoformat()} pelo vulnprio {__version__}. ")
    w(f"{ins['total']} CVEs únicas" + (f" em {ins['hosts']} hosts." if ins["hosts"] else "."))
    w("")

    w("## Resumo")
    w("")
    w("| Prioridade | Prazo | CVEs |")
    w("|---|---|---|")
    for p in PRIORITIES:
        w(f"| **{p}** | {policy.sla_label(p)} | {ins['by_priority'][p]} |")
    w("")

    w("### O que o CVSS sozinho não mostraria")
    w("")
    bullets = []
    if ins["kev"]:
        line = f"**{ins['kev']}** CVEs estão sendo exploradas ativamente (CISA KEV)"
        if ins["ransomware"]:
            line += f", **{ins['ransomware']}** delas usadas em campanhas de ransomware"
        bullets.append(line + ".")
    if ins["kev_medium_or_low"]:
        bullets.append(
            f"**{len(ins['kev_medium_or_low'])}** dessas teriam severidade *Média ou Baixa* pelo CVSS "
            f"e ficariam no fim da fila: {', '.join(ins['kev_medium_or_low'])}."
        )
    elif ins["kev_below_critical"]:
        bullets.append(
            f"**{len(ins['kev_below_critical'])}** dessas não são *Críticas* pelo CVSS: "
            f"{', '.join(ins['kev_below_critical'])}."
        )
    if ins["critical_without_exploitation"]:
        why = f"fora do KEV, EPSS abaixo de {_pct(policy.epss_high)}" if ins["has_epss"] else "fora do KEV"
        bullets.append(
            f"**{len(ins['critical_without_exploitation'])}** CVEs *Críticas* pelo CVSS não têm sinal de "
            f"exploração ({why}): "
            f"{', '.join(ins['critical_without_exploitation'])}. Corrigir, sim, mas depois das exploradas."
        )
    if ins["cvss_divergent"]:
        detail = ", ".join(
            f"{v.cve} (NVD {v.cvss:.1f}, fabricante {v.cvss_cna:.1f})" for v in vulns if v.cvss_divergent
        )
        n = len(ins["cvss_divergent"])
        subject = "CVE tem" if n == 1 else "CVEs têm"
        bullets.append(
            f"**{n}** {subject} notas da NVD e do fabricante em faixas diferentes: {detail}. A priorização usa a maior."
        )
    if not bullets:
        bullets.append("Nesta amostra, a ordem por risco coincide com a ordem por CVSS.")
    out.extend(f"- {b}" for b in bullets)
    w("")

    w("## Fila de correção")
    w("")
    w("| # | Prioridade | CVE | CVSS (faixa) | EPSS | KEV | Hosts | Prazo | Motivo |")
    w("|---|---|---|---|---|---|---|---|---|")
    for i, v in enumerate(vulns, 1):
        kev = "—"
        if v.kev:
            kev = "sim, ransomware" if v.kev.ransomware else "sim"
        hosts = str(len(v.hosts)) if v.hosts else "—"
        w(
            f"| {i} | **{v.priority}** | [{v.cve}](https://nvd.nist.gov/vuln/detail/{v.cve}) | "
            f"{_cvss_cell(v)} | {_pct(v.epss)} | {kev} | {hosts} | {v.due_date} | "
            f"{_md('; '.join(v.reasons))} |"
        )
    w("")

    urgent = [v for v in vulns if v.priority in ("P1", "P2")]
    if urgent:
        w("## Detalhe das prioridades P1 e P2")
        w("")
        for v in urgent:
            title = v.kev.name if v.kev else (sorted(v.names)[0] if v.names else "")
            w(f"### {v.cve} · {v.priority}" + (f" · {_md(title)}" if title else ""))
            w("")
            if v.kev:
                w(f"- **Produto:** {_product(v)}")
            w(f"- **Por quê:** {'; '.join(v.reasons)}")
            if v.cvss_version:
                origin = f" (v{v.cvss_version}, {v.cvss_source})"
            else:
                origin = f" ({v.cvss_source})" if v.cvss_source else ""
            w(
                f"- **CVSS:** {_cvss(v)}"
                + origin
                + (f" · **fabricante:** {v.cvss_cna:.1f} ({v.cvss_cna_source})" if v.cvss_cna is not None else "")
                + f" · **EPSS:** {_pct(v.epss)}"
                + (f" (percentil {_pctl(v.epss_percentile)})" if v.epss_percentile is not None else "")
            )
            if v.cwes:
                w(f"- **Fraqueza:** {', '.join(v.cwes)}")
            if v.hosts:
                w(f"- **Hosts afetados:** {', '.join(sorted(v.hosts))}")
            if v.kev and v.kev.required_action:
                w(f"- **Ação recomendada pela CISA:** {_short(v.kev.required_action)}")
            if v.description:
                w(f"- **Descrição (NVD):** {_short(v.description)}")
            w(f"- **Corrigir até:** {v.due_date}")
            w("")

    w("## Impacto em conformidade (ISO/IEC 27001:2022 e LGPD)")
    w("")
    w("> Sugestão de enquadramento para apoiar o SGSI. Não substitui a análise do responsável")
    w("> pelo SGSI nem parecer jurídico.")
    w("")
    w("| Referência | Tema | CVEs |")
    w("|---|---|---|")
    for ref, desc, cves in compliance_summary(vulns):
        shown = ", ".join(cves[:6]) + (f" e mais {len(cves) - 6}" if len(cves) > 6 else "")
        w(f"| {ref} | {desc} | {shown} |")
    w("")
    if ins["kev"]:
        w(
            "Vulnerabilidades no KEV já são exploradas fora do laboratório: vale checar logs e "
            "EDR dos hosts afetados para descartar comprometimento (A.5.25). Se houver indício de "
            "acesso a dados pessoais, avaliar a comunicação prevista no Art. 48 da LGPD "
            "(Resolução CD/ANPD nº 15/2024, Art. 6º: 3 dias úteis a partir da ciência de que o incidente "
            "afetou dados pessoais, em dobro para agentes de pequeno porte)."
        )
        w("")

    w("## Metodologia")
    w("")
    w("A primeira regra que se aplica define a prioridade:")
    w("")
    w(f"1. **P1** ({policy.sla_label('P1')}): está no catálogo CISA KEV (exploração ativa confirmada).")
    w(f"2. **P2** ({policy.sla_label('P2')}): EPSS ≥ {_pct(policy.epss_high)} ou CVSS ≥ {policy.cvss_critical:.1f}.")
    w(
        f"3. **P3** ({policy.sla_label('P3')}): CVSS ≥ {policy.cvss_high:.1f}, "
        f"EPSS ≥ {_pct(policy.epss_low)}, ou sem dados."
    )
    w(f"4. **P4** ({policy.sla_label('P4')}): o restante.")
    w("")
    w("Hosts marcados como críticos sobem um nível. Os limites são configuráveis na linha de comando.")
    w("")
    w(
        "**CVSS:** a coluna mostra a nota da análise da NVD. Quando o fabricante (CNA) publica outra nota, "
        "a regra usa a maior das duas, e o símbolo ⚠ marca quando elas caem em faixas diferentes."
    )
    w("")
    w("**Fontes:**")
    w("")
    for key in ("kev", "epss", "nvd"):
        if key in provenance:
            w(f"- {provenance[key]}")
    w("")
    return "\n".join(out)


FIELDS = [
    "priority",
    "due_date",
    "cve",
    "cvss",
    "cvss_severity",
    "cvss_source",
    "cvss_cna",
    "cvss_cna_source",
    "cvss_divergent",
    "epss",
    "epss_percentile",
    "kev",
    "kev_ransomware",
    "kev_date_added",
    "hosts",
    "cwes",
    "reasons",
    "controls",
]


def _row(v: Vuln) -> dict:
    return {
        "priority": v.priority,
        "due_date": v.due_date,
        "cve": v.cve,
        "cvss": v.cvss,
        "cvss_severity": v.cvss_severity,
        "cvss_source": v.cvss_source,
        "cvss_cna": v.cvss_cna,
        "cvss_cna_source": v.cvss_cna_source,
        "cvss_divergent": v.cvss_divergent,
        "epss": v.epss,
        "epss_percentile": v.epss_percentile,
        "kev": v.kev is not None,
        "kev_ransomware": bool(v.kev and v.kev.ransomware),
        "kev_date_added": v.kev.date_added if v.kev else None,
        "hosts": sorted(v.hosts),
        "cwes": v.cwes,
        "reasons": v.reasons,
        "controls": [ref for ref, _ in v.controls],
    }


def to_csv(vulns: list[Vuln]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=FIELDS)
    writer.writeheader()
    for v in vulns:
        row = _row(v)
        for key in ("hosts", "cwes", "controls"):
            row[key] = " ".join(row[key])
        row["reasons"] = "; ".join(row["reasons"])
        writer.writerow(row)
    return buf.getvalue()


def to_json(vulns: list[Vuln], policy: Policy, provenance: dict[str, str], today: date | None = None) -> str:
    payload = {
        "generator": f"vulnprio {__version__}",
        "generated_at": (today or date.today()).isoformat(),
        "sources": provenance,
        "summary": insights(vulns, policy),
        "vulnerabilities": [_row(v) for v in vulns],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)
