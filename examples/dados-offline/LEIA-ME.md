# Dados offline de exemplo

Arquivos no formato das fontes oficiais, para rodar o exemplo e os testes sem internet:

- `kev.json`: **recorte real** do catálogo CISA KEV (versão 2026.12.23), só com as CVEs do exemplo.
- `epss.json`: para as 10 CVEs originais, os **valores do FIRST EPSS de 23/12/2026** obtidos na execução
  real, arredondados a 0,1 ponto. As 4 CVEs adicionadas em 26/12 (CVE-2023-0464, CVE-2024-0727,
  CVE-2023-46218 e CVE-2022-40897) têm **valores ilustrativos**.
- `nvd.json`: registros mínimos no formato da NVD API 2.0, com o CVSS da NVD e a CWE. Sem descrições.

Para números atuais, rode o vulnprio sem `--offline`.
