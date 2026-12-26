# Política de segurança

## Versões suportadas

| Versão | Suporte |
|---|---|
| 0.1.x | ✅ |

## Como reportar uma vulnerabilidade

Não abra uma issue pública. Use a aba **Security → Report a vulnerability** deste repositório
ou escreva para **matheus00coelho@gmail.com** com:

- o que você encontrou e onde (arquivo, função, versão);
- como reproduzir;
- o impacto que você enxerga.

Eu respondo em até 7 dias e combino com você o prazo de correção e de divulgação.

## O que o vulnprio envia para fora

Só os **identificadores das CVEs** saem da sua máquina, para as APIs públicas do FIRST EPSS e da
NIST NVD. O catálogo CISA KEV é baixado inteiro. **Hosts, portas, nomes de ativos e qualquer outra
informação do seu scanner nunca são enviados.** O cache local fica em `~/.cache/vulnprio`
(ou em `VULNPRIO_CACHE`) e contém apenas dados públicos.

## Como o próprio projeto é verificado

- Sem dependências externas em tempo de execução: só a biblioteca padrão do Python.
- Análise estática com **CodeQL** (consultas `security-extended`) a cada push e semanalmente.
- Lint com **ruff** e testes automatizados em Python 3.10 a 3.13 no GitHub Actions.
- **Dependabot** acompanha as versões das GitHub Actions usadas nos workflows.
