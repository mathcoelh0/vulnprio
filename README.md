# vulnprio

**Priorização de vulnerabilidades por risco real, não só por CVSS.**
Cruza o export do seu scanner com o catálogo **CISA KEV** (exploração ativa confirmada), o **FIRST EPSS**
(probabilidade de exploração em 30 dias) e o **CVSS** da NVD. O resultado é uma fila P1–P4 com prazo,
motivo de cada decisão e enquadramento sugerido em **ISO/IEC 27001:2022** e **LGPD**.

![tests](https://github.com/mathcoelh0/vulnprio/actions/workflows/tests.yml/badge.svg)
![codeql](https://github.com/mathcoelh0/vulnprio/actions/workflows/codeql.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![deps](https://img.shields.io/badge/depend%C3%AAncias-zero-brightgreen)
![license](https://img.shields.io/badge/licen%C3%A7a-MIT-lightgrey)

*[Read in English](README.en.md)*

---

## O problema

O scanner entrega centenas de achados e o time ordena pelo CVSS. Só que o CVSS mede a **gravidade
técnica** de uma falha, não a **chance de ela ser usada contra você**. Na prática:

- o **Zerologon** (CVE-2020-1472) entrega o controlador de domínio, mas tem CVSS **5.5, "Média"**;
- uma CVE "Média" (CVSS 4.4) pode estar sendo usada **agora** em campanhas de ransomware;
- uma CVE com EPSS de 2,3% pode estar, mesmo assim, no catálogo de exploração confirmada da CISA.

Ordenar só por CVSS manda o time corrigir primeiro o que assusta mais, e não o que está sendo atacado.

## O que o vulnprio faz

- Lê **export CSV do Nessus** (e de scanners com colunas parecidas) ou **qualquer texto com CVEs**.
- Consolida por CVE, mantendo a lista de hosts afetados.
- Enriquece com **KEV**, **EPSS** e **NVD** (CVSS, CWE e descrição).
- Mostra quando a **NVD e o fabricante discordam do CVSS** e prioriza pela nota mais alta.
- Classifica em **P1–P4** com prazo (48 h / 7 / 30 / 90 dias) e **explica o motivo** de cada decisão.
- Sobe um nível o que afeta **ativos críticos** que você indicar.
- Mapeia cada achado para controles do **Anexo A da ISO 27001:2022** e artigos da **LGPD**.
- Gera **Markdown** (para pessoas), **CSV** (para planilha e tickets) ou **JSON** (para automação).
- Pode **quebrar o pipeline de CI** se aparecer algo P1 (`--fail-on P1`).
- **Zero dependências**: só a biblioteca padrão do Python. Tem cache local e modo offline.

## Execução real

Rodado no Windows em **23/12/2026**, com KEV, EPSS e NVD consultados ao vivo, sobre o cenário de
exemplo (hosts fictícios, CVEs reais):

![Comando e resultado no PowerShell](https://raw.githubusercontent.com/mathcoelh0/vulnprio/main/docs/img/execucao-real-2026-12-23.png)

![Relatório gerado: resumo e início da fila](https://raw.githubusercontent.com/mathcoelh0/vulnprio/main/docs/img/relatorio-real-2026-12-23.png)

Das 6 CVEs exploradas ativamente, **3 seriam "Médias" pelo CVSS** e iriam para o fim da fila. Uma delas,
o bypass do Mark of the Web (CVE-2022-41091), tinha **EPSS de só 2,3%**: nem o CVSS nem o EPSS, sozinhos,
a colocariam no topo. O KEV colocou.

## Exemplo reproduzível

```console
$ vulnprio examples/nessus-exemplo.csv --critical-hosts examples/hosts-criticos.txt
```

O exemplo agora tem 14 CVEs, incluindo 4 comuns sem exploração conhecida, para a fila mostrar todas as
prioridades. Para rodar sem internet, use `--offline examples/dados-offline`: o KEV é um recorte real e os
EPSS das 10 CVEs originais são os de 23/12/2026 ([detalhes](examples/dados-offline/LEIA-ME.md)).
Trecho do [relatório completo](examples/relatorio-exemplo.md):

> **O que o CVSS sozinho não mostraria**
> - **6** CVEs estão sendo exploradas ativamente (CISA KEV), **5** delas usadas em campanhas de ransomware.
> - **3** dessas teriam severidade *Média ou Baixa* pelo CVSS e ficariam no fim da fila: CVE-2020-1472, CVE-2023-24880, CVE-2022-41091.

| Prioridade | CVE | CVSS | EPSS | KEV | Motivo |
|---|---|---|---|---|---|
| **P1** | CVE-2020-1472 | 5.5 (Média) | 99,4% | sim, ransomware | explorada ativamente |
| **P1** | CVE-2022-41091 | 5.4 (Média) | 2,3% | sim, ransomware | explorada ativamente |
| **P2** | CVE-2023-38545 | 9.8 (Crítica) | 78,3% | — | alta probabilidade de exploração |
| **P3** | CVE-2023-0464 | 7.5 (Alta) | 0,4% | — | CVSS alto |
| **P4** | CVE-2024-0727 | 5.5 (Média) | 0,3% | — | sem sinal de exploração e severidade moderada |

## Instalação

```bash
git clone https://github.com/mathcoelh0/vulnprio.git
cd vulnprio
pip install .          # instala o comando vulnprio
# ou direto do GitHub, sem clonar:
# pip install git+https://github.com/mathcoelh0/vulnprio.git
# ou, sem instalar nada:
python -m vulnprio --help
```

Requer Python 3.10 ou mais recente.

## Uso

```bash
vulnprio export-nessus.csv                        # relatório Markdown na tela
vulnprio export-nessus.csv -o relatorio.md        # salva em arquivo
vulnprio export-nessus.csv -f csv -o fila.csv     # fila para planilha ou tickets
vulnprio --cve CVE-2021-44228 CVE-2024-3094       # consulta rápida
vulnprio boletim.txt                              # extrai CVEs de qualquer texto
vulnprio scan.csv --critical-hosts hosts.txt      # ativos críticos sobem um nível
vulnprio scan.csv --no-nvd                        # mais rápido: usa o CVSS do scanner
vulnprio scan.csv --fail-on P1                    # sai com código 2 se houver P1
vulnprio scan.csv --offline pasta/                # sem internet: kev.json, epss.json, nvd.json locais
```

Ajuste os limites com `--epss-high` (padrão 0.10) e `--epss-low` (padrão 0.01).

## Como prioriza

A primeira regra que se aplica define a prioridade. As regras são simples de propósito: qualquer
pessoa do time consegue conferir por que uma CVE caiu onde caiu.

| Prioridade | Prazo | Regra |
|---|---|---|
| **P1** | 48 h | Está no **CISA KEV**: exploração ativa confirmada. |
| **P2** | 7 dias | **EPSS ≥ 10%** ou **CVSS ≥ 9.0**. |
| **P3** | 30 dias | **CVSS ≥ 7.0**, **EPSS ≥ 1%**, ou sem dados (revisão manual). |
| **P4** | 90 dias | O restante. |

Dentro da mesma prioridade, vêm primeiro as CVEs usadas em ransomware e, depois, as de maior EPSS e CVSS.
Hosts listados em `--critical-hosts` sobem um nível (P3 vira P2, por exemplo).

**CVSS da NVD x do fabricante.** A NVD faz a própria análise, e o fabricante (CNA) pode publicar outra
nota. O relatório mostra a da NVD, porque é a que os scanners costumam exibir, e usa **a maior das duas**
nas regras. Quando elas caem em faixas diferentes, a coluna marca ⚠ com a nota do fabricante
(por exemplo, `5.5 (Média) ⚠ fabricante 9.8`) e o resumo lista essas CVEs.

## Fontes de dados

| Fonte | O que traz | Atualização |
|---|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CVEs com exploração confirmada, uso em ransomware, ação recomendada | Dias úteis |
| [FIRST EPSS](https://www.first.org/epss/) | Probabilidade de exploração nos próximos 30 dias | Diária |
| [NIST NVD](https://nvd.nist.gov/developers/vulnerabilities) | CVSS, CWE e descrição | Contínua |

Sem chave de API, a NVD aceita 5 requisições a cada 30 segundos. Para listas grandes,
[peça uma chave gratuita](https://nvd.nist.gov/developers/request-an-api-key) e defina `NVD_API_KEY`
ou use `--no-nvd`. As respostas ficam em cache em `~/.cache/vulnprio` (ou em `VULNPRIO_CACHE`).

## Conformidade: ISO/IEC 27001:2022 e LGPD

Cada achado recebe referências sugeridas:

- **A.8.8** Gestão de vulnerabilidades técnicas: sempre.
- **A.5.7** Inteligência de ameaças: quando a prioridade vem de KEV ou EPSS alto.
- **A.5.25** Avaliação de eventos: quando há exploração ativa, porque vale checar se o host já foi comprometido.
- Controles ligados à **causa** (pela CWE): A.8.28 Codificação segura, A.8.5 Autenticação segura,
  A.5.15/A.8.3 Controle de acesso, A.5.17 Informações de autenticação, A.8.24 Criptografia, A.8.9 Configuração.
- **LGPD Art. 46** (medidas de segurança) sempre, e **Art. 48** (comunicação de incidente) quando há exploração ativa.

> É um apoio para o SGSI e para o reporte à gestão, não um parecer de auditoria nem jurídico.

## Uso em CI (GitHub Actions)

```yaml
- name: Priorizar vulnerabilidades
  run: |
    pip install git+https://github.com/mathcoelh0/vulnprio.git
    vulnprio relatorio-scanner.csv -o prioridades.md --fail-on P1
```

## Limitações

- O **KEV** registra exploração **confirmada** e publicada pela CISA. Uma CVE fora do KEV não é
  necessariamente segura.
- **EPSS** é probabilidade, não certeza, e não conhece o seu ambiente.
- O vulnprio não sabe se o serviço vulnerável está **exposto à internet**. Use `--critical-hosts` para
  dar esse contexto.
- Algumas CVEs recentes ainda não têm CVSS na NVD. Nesse caso vale o CVSS do scanner ou a revisão manual.

## Roadmap

- [x] Divergência de CVSS entre NVD e fabricante (0.1.0)
- [ ] SSVC da CISA (Vulnrichment) como quarta fonte
- [ ] Saída em HTML com gráficos
- [ ] Contexto de exposição (internet / interna) por host
- [ ] Importar o formato `.nessus` e exports do OpenVAS, Qualys e Trivy
- [ ] Relatório em inglês (`--lang en`)
- [ ] Criar tickets no Jira direto a partir da fila
- [ ] Acompanhar a evolução entre dois scans (o que entrou, o que foi corrigido)

## Testes

```bash
pip install pytest ruff
pytest
ruff check . && ruff format --check .
```

São 33 testes: regras de priorização, leitura de entradas, relatório, mapeamento de conformidade e o
modo online com as APIs simuladas (fallback do KEV, lotes do EPSS, chave da NVD). Rodam offline, com o
recorte real do KEV em `tests/fixtures/`. No GitHub Actions também rodam o ruff e o CodeQL.

## Segurança

Só os **IDs das CVEs** saem da sua máquina; hosts e demais dados do scanner nunca são enviados.
Para reportar uma vulnerabilidade, veja o [SECURITY.md](SECURITY.md).

## Autor

**Matheus Coelho**, analista de Segurança da Informação (SOC, gestão de vulnerabilidades e GRC).
[LinkedIn](https://www.linkedin.com/in/matheus-coelhosec/)

## Licença

[MIT](LICENSE)
