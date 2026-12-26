# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/);
o projeto segue [versionamento semântico](https://semver.org/lang/pt-BR/).

## [0.1.0] - 2026-12-26

Primeira versão publicada.

### Funcionalidades

- Leitura de export CSV do Nessus (e de scanners com colunas parecidas) ou de qualquer texto com CVEs.
- Enriquecimento com CISA KEV (com espelho oficial no GitHub como alternativa), FIRST EPSS e NIST NVD.
- Fila de correção P1–P4 com prazos (48 h / 7 / 30 / 90 dias) e o motivo de cada decisão.
- **Divergência de CVSS:** mostra a nota da NVD e a do fabricante (CNA) quando diferem, prioriza pela
  maior e marca com ⚠ quando as duas caem em faixas de severidade diferentes.
- Hosts críticos sobem um nível (`--critical-hosts`).
- Mapeamento sugerido para ISO/IEC 27001:2022 (Anexo A) e LGPD.
- Saídas em Markdown, CSV e JSON; `--fail-on` para pipelines de CI.
- Cache local, modo offline e nenhuma dependência externa.

### Qualidade e segurança

- 33 testes automatizados (incluindo o modo online com APIs simuladas) em Python 3.10 a 3.13.
- Lint e formatação com ruff, análise estática com CodeQL e política de segurança (`SECURITY.md`).
- Exemplo com 14 CVEs, incluindo casos sem exploração conhecida (P3 e P4), e evidência de execução
  real em 23/12/2026.
