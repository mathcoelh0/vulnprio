"""Estruturas de dados usadas em todo o projeto."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    """Uma linha de entrada: uma CVE vista (opcionalmente) em um host."""

    cve: str
    host: str | None = None
    port: str | None = None
    name: str | None = None
    cvss: float | None = None  # CVSS informado pelo scanner, se houver


@dataclass
class KevEntry:
    date_added: str
    due_date: str
    ransomware: bool
    vendor: str
    product: str
    name: str
    required_action: str
    cwes: list[str] = field(default_factory=list)


@dataclass
class NvdEntry:
    cvss: float | None
    cvss_version: str | None
    cvss_vector: str | None
    cwes: list[str]
    description: str | None


@dataclass
class Vuln:
    """Uma CVE consolidada (todas as ocorrências), enriquecida e classificada."""

    cve: str
    hosts: set[str] = field(default_factory=set)
    names: set[str] = field(default_factory=set)
    cvss: float | None = None
    cvss_version: str | None = None
    cvss_source: str | None = None  # "NVD" ou "scanner"
    epss: float | None = None
    epss_percentile: float | None = None
    kev: KevEntry | None = None
    cwes: list[str] = field(default_factory=list)
    description: str | None = None
    critical_asset: bool = False
    priority: str = "P4"
    sla_days: int = 90
    due_date: str | None = None
    reasons: list[str] = field(default_factory=list)
    controls: list[tuple[str, str]] = field(default_factory=list)

    @property
    def cvss_severity(self) -> str:
        """Faixa de severidade que o CVSS sozinho daria (para comparação)."""
        if self.cvss is None:
            return "Sem CVSS"
        if self.cvss >= 9.0:
            return "Crítica"
        if self.cvss >= 7.0:
            return "Alta"
        if self.cvss >= 4.0:
            return "Média"
        if self.cvss > 0:
            return "Baixa"
        return "Nenhuma"
