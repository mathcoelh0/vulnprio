# vulnprio

**Risk-based vulnerability prioritization, not just CVSS.**
Joins your scanner export with **CISA KEV** (confirmed in-the-wild exploitation), **FIRST EPSS**
(probability of exploitation in the next 30 days) and **NVD CVSS**. You get a P1–P4 queue with due
dates, the reason behind every decision, and a suggested mapping to **ISO/IEC 27001:2022** and Brazil's
data protection law (**LGPD**).

*[Leia em português](README.md)* · The tool's reports are in Brazilian Portuguese.

## Why

CVSS measures how **severe** a flaw is, not how **likely** it is to be used against you. A "Medium"
CVE (CVSS 4.4) can be under active ransomware use today, while a "Critical" one (9.8) may never have
been exploited outside a lab. Sorting by CVSS alone sends the team after what looks scariest instead
of what is being attacked.

## Features

- Reads **Nessus CSV exports** (and similar scanner CSVs) or **any text containing CVE IDs**.
- Consolidates by CVE and keeps the list of affected hosts.
- Enriches with **KEV**, **EPSS** and **NVD** (CVSS, CWE, description).
- Ranks into **P1–P4** with SLAs (48 h / 7 / 30 / 90 days) and **explains every decision**.
- Bumps findings on **critical assets** you list by one level.
- Maps findings to **ISO 27001:2022 Annex A** controls and **LGPD** articles.
- Outputs **Markdown**, **CSV** or **JSON**, and can **fail a CI pipeline** on P1 (`--fail-on P1`).
- **Zero dependencies** (Python standard library only), local cache and offline mode.

## Quick start

```bash
git clone https://github.com/mathcoelh0/vulnprio.git && cd vulnprio
pip install .
vulnprio examples/nessus-exemplo.csv --critical-hosts examples/hosts-criticos.txt
```

Requires Python 3.10+. Set `NVD_API_KEY` for faster NVD lookups, or use `--no-nvd`.

## Ranking rules

| Priority | SLA | Rule |
|---|---|---|
| **P1** | 48 h | Listed in **CISA KEV** |
| **P2** | 7 days | **EPSS ≥ 10%** or **CVSS ≥ 9.0** |
| **P3** | 30 days | **CVSS ≥ 7.0**, **EPSS ≥ 1%**, or no data (manual review) |
| **P4** | 90 days | Everything else |

## Limitations

KEV only lists **confirmed and published** exploitation. EPSS is a probability and knows nothing about
your environment. vulnprio does not know whether a service is internet-facing; use `--critical-hosts`
to add that context.

## Author

**Matheus Coelho**, Information Security Analyst (SOC, vulnerability management, GRC).
[LinkedIn](https://www.linkedin.com/in/matheus-c-38396a2bb)

License: [MIT](LICENSE)
