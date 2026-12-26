> **Relatório de exemplo.** Hosts fictícios. KEV real (versão 2026.12.23); EPSS de 23/12/2026 para as 10 CVEs
> originais e ilustrativo para as 4 adicionadas em 26/12 ([detalhes](dados-offline/LEIA-ME.md)).
> Gerado com: `vulnprio examples/nessus-exemplo.csv --offline examples/dados-offline --critical-hosts examples/hosts-criticos.txt`

# Relatório de priorização de vulnerabilidades

Gerado em 2026-12-23 pelo vulnprio 0.1.0. 
14 CVEs únicas em 10 hosts.

## Resumo

| Prioridade | Prazo | CVEs |
|---|---|---|
| **P1** | 48 h | 7 |
| **P2** | 7 dias | 3 |
| **P3** | 30 dias | 1 |
| **P4** | 90 dias | 3 |

### O que o CVSS sozinho não mostraria

- **6** CVEs estão sendo exploradas ativamente (CISA KEV), **5** delas usadas em campanhas de ransomware.
- **3** dessas teriam severidade *Média ou Baixa* pelo CVSS e ficariam no fim da fila: CVE-2020-1472, CVE-2023-24880, CVE-2022-41091.

## Fila de correção

| # | Prioridade | CVE | CVSS (faixa) | EPSS | KEV | Hosts | Prazo | Motivo |
|---|---|---|---|---|---|---|---|---|
| 1 | **P1** | [CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) | 10.0 (Crítica) | 99,9% | sim, ransomware | 2 | 2026-12-25 | explorada ativamente (CISA KEV desde 2021-12-10), usada em campanhas de ransomware |
| 2 | **P1** | [CVE-2023-4966](https://nvd.nist.gov/vuln/detail/CVE-2023-4966) | 7.5 (Alta) | 99,9% | sim, ransomware | 1 | 2026-12-25 | explorada ativamente (CISA KEV desde 2023-10-18), usada em campanhas de ransomware |
| 3 | **P1** | [CVE-2020-1472](https://nvd.nist.gov/vuln/detail/CVE-2020-1472) | 5.5 (Média) | 99,4% | sim, ransomware | 1 | 2026-12-25 | explorada ativamente (CISA KEV desde 2021-11-03), usada em campanhas de ransomware |
| 4 | **P1** | [CVE-2023-24880](https://nvd.nist.gov/vuln/detail/CVE-2023-24880) | 4.4 (Média) | 84,3% | sim, ransomware | 2 | 2026-12-25 | explorada ativamente (CISA KEV desde 2023-03-14), usada em campanhas de ransomware |
| 5 | **P1** | [CVE-2022-41091](https://nvd.nist.gov/vuln/detail/CVE-2022-41091) | 5.4 (Média) | 2,3% | sim, ransomware | 1 | 2026-12-25 | explorada ativamente (CISA KEV desde 2022-11-08), usada em campanhas de ransomware |
| 6 | **P1** | [CVE-2021-3156](https://nvd.nist.gov/vuln/detail/CVE-2021-3156) | 7.8 (Alta) | 99,9% | sim | 1 | 2026-12-25 | explorada ativamente (CISA KEV desde 2022-04-06) |
| 7 | **P1** | [CVE-2024-3094](https://nvd.nist.gov/vuln/detail/CVE-2024-3094) | 10.0 (Crítica) | 90,9% | — | 1 | 2026-12-25 | alta probabilidade de exploração (EPSS 90,9%); afeta ativo crítico (sobe um nível) |
| 8 | **P2** | [CVE-2024-6387](https://nvd.nist.gov/vuln/detail/CVE-2024-6387) | 8.1 (Alta) | 99,5% | — | 1 | 2026-12-30 | alta probabilidade de exploração (EPSS 99,5%) |
| 9 | **P2** | [CVE-2023-38545](https://nvd.nist.gov/vuln/detail/CVE-2023-38545) | 9.8 (Crítica) | 78,3% | — | 2 | 2026-12-30 | alta probabilidade de exploração (EPSS 78,3%) |
| 10 | **P2** | [CVE-2022-0778](https://nvd.nist.gov/vuln/detail/CVE-2022-0778) | 7.5 (Alta) | 73,2% | — | 1 | 2026-12-30 | alta probabilidade de exploração (EPSS 73,2%) |
| 11 | **P3** | [CVE-2023-0464](https://nvd.nist.gov/vuln/detail/CVE-2023-0464) | 7.5 (Alta) | 0,4% | — | 1 | 2027-01-22 | CVSS alto (7.5) |
| 12 | **P4** | [CVE-2024-0727](https://nvd.nist.gov/vuln/detail/CVE-2024-0727) | 5.5 (Média) | 0,3% | — | 1 | 2027-03-23 | sem sinal de exploração e severidade moderada |
| 13 | **P4** | [CVE-2023-46218](https://nvd.nist.gov/vuln/detail/CVE-2023-46218) | 6.5 (Média) | 0,2% | — | 1 | 2027-03-23 | sem sinal de exploração e severidade moderada |
| 14 | **P4** | [CVE-2022-40897](https://nvd.nist.gov/vuln/detail/CVE-2022-40897) | 5.9 (Média) | 0,2% | — | 1 | 2027-03-23 | sem sinal de exploração e severidade moderada |

## Detalhe das prioridades P1 e P2

### CVE-2021-44228 · P1 · Apache Log4j2 Remote Code Execution Vulnerability

- **Produto:** Apache Log4j2
- **Por quê:** explorada ativamente (CISA KEV desde 2021-12-10), usada em campanhas de ransomware
- **CVSS:** 10.0 (v3.1, NVD) · **EPSS:** 99,9%
- **Fraqueza:** CWE-502, CWE-400, CWE-20
- **Hosts afetados:** srv-app-01, srv-app-02
- **Ação recomendada pela CISA:** For all affected software assets for which updates exist, the only acceptable remediation actions are: 1) Apply updates; OR 2) remove affected assets from agency networks. Temporary mitigations using one of the measures provided at https://www.cisa.gov/uscert/ed-22-02-apache-log…
- **Corrigir até:** 2026-12-25

### CVE-2023-4966 · P1 · Citrix NetScaler ADC and NetScaler Gateway Buffer Overflow Vulnerability

- **Produto:** Citrix NetScaler ADC and NetScaler Gateway
- **Por quê:** explorada ativamente (CISA KEV desde 2023-10-18), usada em campanhas de ransomware
- **CVSS:** 7.5 (v3.1, NVD) · **EPSS:** 99,9%
- **Fraqueza:** CWE-119
- **Hosts afetados:** vpn-gw-01
- **Ação recomendada pela CISA:** Apply mitigations and kill all active and persistent sessions per vendor instructions [https://www.netscaler.com/blog/news/cve-2023-4966-critical-security-update-now-available-for-netscaler-adc-and-netscaler-gateway/] OR discontinue use of the product if mitigations are unavaila…
- **Corrigir até:** 2026-12-25

### CVE-2020-1472 · P1 · Microsoft Netlogon Privilege Escalation Vulnerability

- **Produto:** Microsoft Netlogon
- **Por quê:** explorada ativamente (CISA KEV desde 2021-11-03), usada em campanhas de ransomware
- **CVSS:** 5.5 (v3.1, NVD) · **EPSS:** 99,4%
- **Fraqueza:** CWE-330
- **Hosts afetados:** srv-ad-01
- **Ação recomendada pela CISA:** Apply updates per vendor instructions.
- **Corrigir até:** 2026-12-25

### CVE-2023-24880 · P1 · Microsoft Windows SmartScreen Security Feature Bypass Vulnerability

- **Produto:** Microsoft Windows
- **Por quê:** explorada ativamente (CISA KEV desde 2023-03-14), usada em campanhas de ransomware
- **CVSS:** 4.4 (v3.1, NVD) · **EPSS:** 84,3%
- **Fraqueza:** CWE-863
- **Hosts afetados:** ws-fin-014, ws-rh-007
- **Ação recomendada pela CISA:** Apply updates per vendor instructions.
- **Corrigir até:** 2026-12-25

### CVE-2022-41091 · P1 · Microsoft Windows Mark of the Web (MOTW) Security Feature Bypass Vulnerability

- **Produto:** Microsoft Windows
- **Por quê:** explorada ativamente (CISA KEV desde 2022-11-08), usada em campanhas de ransomware
- **CVSS:** 5.4 (v3.1, NVD) · **EPSS:** 2,3%
- **Fraqueza:** CWE-863
- **Hosts afetados:** ws-fin-014
- **Ação recomendada pela CISA:** Apply updates per vendor instructions.
- **Corrigir até:** 2026-12-25

### CVE-2021-3156 · P1 · Sudo Heap-Based Buffer Overflow Vulnerability

- **Produto:** Sudo
- **Por quê:** explorada ativamente (CISA KEV desde 2022-04-06)
- **CVSS:** 7.8 (v3.1, NVD) · **EPSS:** 99,9%
- **Fraqueza:** CWE-193
- **Hosts afetados:** srv-bastion-01
- **Ação recomendada pela CISA:** Apply updates per vendor instructions.
- **Corrigir até:** 2026-12-25

### CVE-2024-3094 · P1 · XZ Utils Backdoor

- **Por quê:** alta probabilidade de exploração (EPSS 90,9%); afeta ativo crítico (sobe um nível)
- **CVSS:** 10.0 (v3.1, NVD) · **EPSS:** 90,9%
- **Fraqueza:** CWE-506
- **Hosts afetados:** srv-build-01
- **Corrigir até:** 2026-12-25

### CVE-2024-6387 · P2 · OpenSSH Signal Handler Race Condition (regreSSHion)

- **Por quê:** alta probabilidade de exploração (EPSS 99,5%)
- **CVSS:** 8.1 (v3.1, NVD) · **EPSS:** 99,5%
- **Fraqueza:** CWE-364
- **Hosts afetados:** srv-bastion-01
- **Corrigir até:** 2026-12-30

### CVE-2023-38545 · P2 · curl SOCKS5 Heap Buffer Overflow

- **Por quê:** alta probabilidade de exploração (EPSS 78,3%)
- **CVSS:** 9.8 (v3.1, NVD) · **EPSS:** 78,3%
- **Fraqueza:** CWE-787
- **Hosts afetados:** srv-app-01, srv-app-02
- **Corrigir até:** 2026-12-30

### CVE-2022-0778 · P2 · OpenSSL BN_mod_sqrt Infinite Loop

- **Por quê:** alta probabilidade de exploração (EPSS 73,2%)
- **CVSS:** 7.5 (v3.1, NVD) · **EPSS:** 73,2%
- **Fraqueza:** CWE-835
- **Hosts afetados:** srv-web-01
- **Corrigir até:** 2026-12-30

## Impacto em conformidade (ISO/IEC 27001:2022 e LGPD)

> Sugestão de enquadramento para apoiar o SGSI. Não substitui a análise do responsável
> pelo SGSI nem parecer jurídico.

| Referência | Tema | CVEs |
|---|---|---|
| A.5.7 | Inteligência de ameaças | CVE-2021-44228, CVE-2023-4966, CVE-2020-1472, CVE-2023-24880, CVE-2022-41091, CVE-2021-3156 e mais 4 |
| A.5.15 | Controle de acesso | CVE-2023-24880, CVE-2022-41091 |
| A.5.25 | Avaliação e decisão sobre eventos de segurança da informação | CVE-2021-44228, CVE-2023-4966, CVE-2020-1472, CVE-2023-24880, CVE-2022-41091, CVE-2021-3156 |
| A.8.3 | Restrição de acesso à informação | CVE-2023-24880, CVE-2022-41091 |
| A.8.8 | Gestão de vulnerabilidades técnicas | CVE-2021-44228, CVE-2023-4966, CVE-2020-1472, CVE-2023-24880, CVE-2022-41091, CVE-2021-3156 e mais 8 |
| A.8.24 | Uso de criptografia | CVE-2020-1472, CVE-2023-0464 |
| A.8.28 | Codificação segura | CVE-2021-44228 |
| LGPD Art. 46 | medidas de segurança técnicas e administrativas para proteger dados pessoais | CVE-2021-44228, CVE-2023-4966, CVE-2020-1472, CVE-2023-24880, CVE-2022-41091, CVE-2021-3156 e mais 8 |
| LGPD Art. 48 | comunicação de incidente à ANPD e ao titular quando houver risco ou dano relevante | CVE-2021-44228, CVE-2023-4966, CVE-2020-1472, CVE-2023-24880, CVE-2022-41091, CVE-2021-3156 |

Vulnerabilidades no KEV já são exploradas fora do laboratório: vale checar logs e EDR dos hosts afetados para descartar comprometimento (A.5.25). Se houver indício de acesso a dados pessoais, avaliar a comunicação prevista no Art. 48 da LGPD (Resolução CD/ANPD nº 15/2024, Art. 6º: 3 dias úteis a partir da ciência de que o incidente afetou dados pessoais, em dobro para agentes de pequeno porte).

## Metodologia

A primeira regra que se aplica define a prioridade:

1. **P1** (48 h): está no catálogo CISA KEV (exploração ativa confirmada).
2. **P2** (7 dias): EPSS ≥ 10,0% ou CVSS ≥ 9.0.
3. **P3** (30 dias): CVSS ≥ 7.0, EPSS ≥ 1,0%, ou sem dados.
4. **P4** (90 dias): o restante.

Hosts marcados como críticos sobem um nível. Os limites são configuráveis na linha de comando.

**CVSS:** a coluna mostra a nota da análise da NVD. Quando o fabricante (CNA) publica outra nota, a regra usa a maior das duas, e o símbolo ⚠ marca quando elas caem em faixas diferentes.

**Fontes:**

- CISA KEV versão 2026.12.23 (6 CVEs, arquivo local)
- FIRST EPSS (arquivo local, pontuação de 2026-12-23)
- NIST NVD (arquivo local)
