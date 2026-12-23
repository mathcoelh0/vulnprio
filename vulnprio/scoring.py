"""Regras de priorização. Simples de propósito: cada decisão tem um motivo legível."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta

from .models import Vuln

PRIORITIES = ("P1", "P2", "P3", "P4")


@dataclass(frozen=True)
class Policy:
    epss_high: float = 0.10  # >= 10% de chance de exploração em 30 dias
    epss_low: float = 0.01  # >= 1%
    cvss_critical: float = 9.0
    cvss_high: float = 7.0
    sla_days: dict = field(default_factory=lambda: {"P1": 2, "P2": 7, "P3": 30, "P4": 90})

    def sla_label(self, priority: str) -> str:
        days = self.sla_days[priority]
        return f"{days * 24} h" if days <= 2 else f"{days} dias"


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%".replace(".", ",")


def classify(v: Vuln, policy: Policy, today: date | None = None) -> Vuln:
    """Define prioridade, prazo e motivos. A primeira regra que casar vence."""
    today = today or date.today()
    reasons: list[str] = []

    if v.kev is not None:
        priority = "P1"
        msg = f"explorada ativamente (CISA KEV desde {v.kev.date_added})"
        if v.kev.ransomware:
            msg += ", usada em campanhas de ransomware"
        reasons.append(msg)
    elif v.epss is not None and v.epss >= policy.epss_high:
        priority = "P2"
        reasons.append(f"alta probabilidade de exploração (EPSS {_pct(v.epss)})")
    elif v.cvss is not None and v.cvss >= policy.cvss_critical:
        priority = "P2"
        reasons.append(f"CVSS crítico ({v.cvss:.1f}) sem exploração conhecida")
    elif v.cvss is not None and v.cvss >= policy.cvss_high:
        priority = "P3"
        reasons.append(f"CVSS alto ({v.cvss:.1f})")
    elif v.epss is not None and v.epss >= policy.epss_low:
        priority = "P3"
        reasons.append(f"EPSS acima de {_pct(policy.epss_low)} ({_pct(v.epss)})")
    elif v.cvss is None and v.epss is None:
        priority = "P3"
        reasons.append("sem CVSS nem EPSS: revisar manualmente")
    else:
        priority = "P4"
        reasons.append("sem sinal de exploração e severidade moderada")

    if v.critical_asset and priority != "P1":
        priority = PRIORITIES[PRIORITIES.index(priority) - 1]
        reasons.append("afeta ativo crítico (sobe um nível)")

    v.priority = priority
    v.sla_days = policy.sla_days[priority]
    v.due_date = (today + timedelta(days=v.sla_days)).isoformat()
    v.reasons = reasons
    return v


def sort_key(v: Vuln) -> tuple:
    """Ordena por prioridade e, dentro dela, pelo maior risco."""
    return (
        PRIORITIES.index(v.priority),
        0 if v.kev and v.kev.ransomware else 1,
        -(v.epss or 0.0),
        -(v.cvss or 0.0),
        v.cve,
    )
