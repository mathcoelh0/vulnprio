"""Mapeamento sugerido para ISO/IEC 27001:2022 (Anexo A) e LGPD.

É um apoio à análise, não um parecer de auditoria nem jurídico: quem decide
o enquadramento é o responsável pelo SGSI (e o jurídico, no caso da LGPD).
"""

from __future__ import annotations

from .models import Vuln

ISO = {
    "A.5.7": "Inteligência de ameaças",
    "A.5.15": "Controle de acesso",
    "A.5.17": "Informações de autenticação",
    "A.5.25": "Avaliação e decisão sobre eventos de segurança da informação",
    "A.8.3": "Restrição de acesso à informação",
    "A.8.5": "Autenticação segura",
    "A.8.8": "Gestão de vulnerabilidades técnicas",
    "A.8.9": "Gestão de configuração",
    "A.8.24": "Uso de criptografia",
    "A.8.28": "Codificação segura",
}

LGPD = {
    "Art. 46": "medidas de segurança técnicas e administrativas para proteger dados pessoais",
    "Art. 48": "comunicação de incidente à ANPD e ao titular quando houver risco ou dano relevante",
    "Art. 49": "sistemas de tratamento estruturados para atender aos requisitos de segurança",
}

# Família de fraqueza (CWE) -> controles que tratam a causa, além do patch.
CWE_TO_ISO: dict[str, tuple[str, ...]] = {}


def _register(cwes: str, controls: tuple[str, ...]) -> None:
    for cwe in cwes.split():
        CWE_TO_ISO[f"CWE-{cwe}"] = controls


# Injeção, validação de entrada, desserialização, SSRF, upload: causa no código.
_register("20 22 77 78 79 89 94 434 502 611 918", ("A.8.28",))
# Autenticação fraca ou ausente.
_register("287 288 290 306 1390", ("A.8.5",))
# Autorização / controle de acesso / privilégios.
_register("269 276 284 285 639 862 863", ("A.5.15", "A.8.3"))
# Credenciais embutidas ou mal protegidas.
_register("259 521 522 798", ("A.5.17",))
# Criptografia e validação de certificado.
_register("295 311 319 326 327 330", ("A.8.24",))
# Configuração insegura por padrão.
_register("16 1188", ("A.8.9",))


def map_controls(v: Vuln) -> list[tuple[str, str]]:
    """Lista ordenada de (referência, descrição) aplicáveis a uma vulnerabilidade."""
    refs: list[str] = ["A.8.8"]
    if v.kev is not None or (v.epss is not None and v.epss >= 0.10):
        refs.append("A.5.7")  # a priorização usa inteligência de ameaças
    if v.kev is not None:
        refs.append("A.5.25")  # exploração ativa: avaliar se já há incidente
    for cwe in v.cwes:
        for ref in CWE_TO_ISO.get(cwe, ()):
            if ref not in refs:
                refs.append(ref)
    out = [(ref, ISO[ref]) for ref in refs]
    out.append(("LGPD Art. 46", LGPD["Art. 46"]))
    if v.kev is not None:
        out.append(("LGPD Art. 48", LGPD["Art. 48"]))
    return out


def compliance_summary(vulns: list[Vuln]) -> list[tuple[str, str, list[str]]]:
    """Agrupa: (referência, descrição, CVEs), na ordem em que as referências aparecem."""
    table: dict[str, tuple[str, list[str]]] = {}
    for v in vulns:
        for ref, desc in v.controls:
            table.setdefault(ref, (desc, []))[1].append(v.cve)

    def order(ref: str) -> tuple:
        if ref.startswith("LGPD"):
            return (1, int(ref.split()[-1]))
        major, minor = ref[2:].split(".")
        return (0, int(major), int(minor))

    return [(ref, table[ref][0], table[ref][1]) for ref in sorted(table, key=order)]
