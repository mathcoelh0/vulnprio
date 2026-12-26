"""Fontes públicas de inteligência: CISA KEV, FIRST EPSS e NIST NVD.

Tudo com a biblioteca padrão do Python, cache local e modo offline
(para ambientes sem internet e para os testes).
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from . import __version__
from .models import KevEntry, NvdEntry

KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # Espelho oficial mantido pela própria CISA no GitHub.
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

USER_AGENT = f"vulnprio/{__version__}"
EPSS_BATCH = 100  # o parâmetro cve aceita até 2000 caracteres
KEV_TTL = 24 * 3600
NVD_TTL = 7 * 24 * 3600


class SourceError(RuntimeError):
    pass


def log(msg: str) -> None:
    print(msg, file=sys.stderr)


def default_cache_dir() -> Path:
    env = os.environ.get("VULNPRIO_CACHE")
    if env:
        return Path(env)
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / "vulnprio"


def http_get_json(url: str, headers: dict | None = None, retries: int = 3) -> dict:
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    hdrs.update(headers or {})
    last: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            last = exc
            if exc.code not in (403, 429, 500, 502, 503, 504):
                break
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last = exc
        time.sleep(2 * (attempt + 1))
    raise SourceError(f"falha ao consultar {url}: {last}")


@dataclass
class Sources:
    """Reúne as três fontes e lembra de onde e de quando veio cada dado."""

    cache_dir: Path = field(default_factory=default_cache_dir)
    offline_dir: Path | None = None
    refresh: bool = False
    nvd_api_key: str | None = field(default_factory=lambda: os.environ.get("NVD_API_KEY"))
    provenance: dict[str, str] = field(default_factory=dict)

    # ---------- utilidades de cache ----------
    def _cache_read(self, name: str, ttl: int | None) -> dict | None:
        path = self.cache_dir / name
        if self.refresh or not path.exists():
            return None
        if ttl is not None and time.time() - path.stat().st_mtime > ttl:
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def _cache_write(self, name: str, data: dict) -> None:
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            (self.cache_dir / name).write_text(json.dumps(data), encoding="utf-8")
        except OSError:
            pass  # cache é conveniência, não requisito

    def _offline(self, name: str) -> dict | None:
        if self.offline_dir is None:
            return None
        path = self.offline_dir / name
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    # ---------- CISA KEV ----------
    def kev(self) -> dict[str, KevEntry]:
        if self.offline_dir is not None:
            data = self._offline("kev.json")
            if data is None:
                raise SourceError(f"modo offline: {self.offline_dir / 'kev.json'} não encontrado")
            origin = "arquivo local"
        else:
            data = self._cache_read("kev.json", KEV_TTL)
            origin = "cache"
            if data is None:
                errors = []
                for url in KEV_URLS:
                    try:
                        data = http_get_json(url)
                        origin = url
                        break
                    except SourceError as exc:
                        errors.append(str(exc))
                if data is None:
                    raise SourceError("CISA KEV indisponível: " + " | ".join(errors))
                self._cache_write("kev.json", data)
        self.provenance["kev"] = (
            f"CISA KEV versão {data.get('catalogVersion', '?')} "
            f"({data.get('count', len(data.get('vulnerabilities', [])))} CVEs, {origin})"
        )
        out: dict[str, KevEntry] = {}
        for v in data.get("vulnerabilities", []):
            out[v["cveID"].upper()] = KevEntry(
                date_added=v.get("dateAdded", ""),
                due_date=v.get("dueDate", ""),
                ransomware=str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
                vendor=v.get("vendorProject", ""),
                product=v.get("product", ""),
                name=v.get("vulnerabilityName", ""),
                required_action=v.get("requiredAction", ""),
                cwes=list(v.get("cwes") or []),
            )
        return out

    # ---------- FIRST EPSS ----------
    def epss(self, cves: list[str]) -> dict[str, tuple[float, float | None]]:
        """Retorna {cve: (epss, percentil)}. CVEs sem pontuação ficam de fora."""
        if not cves:
            return {}
        if self.offline_dir is not None:
            data = self._offline("epss.json") or {}
            rows = data.get("data", [])
            score_date = rows[0].get("date", "?") if rows else "?"
            self.provenance["epss"] = f"FIRST EPSS (arquivo local, pontuação de {score_date})"
            return self._parse_epss(rows)

        cache_name = f"epss-{date.today().isoformat()}.json"
        cached = self._cache_read(cache_name, None) or {}
        missing = [c for c in cves if c not in cached]
        rows: list[dict] = []
        for i in range(0, len(missing), EPSS_BATCH):
            batch = missing[i : i + EPSS_BATCH]
            url = f"{EPSS_URL}?{urllib.parse.urlencode({'cve': ','.join(batch)})}"
            payload = http_get_json(url)
            rows.extend(payload.get("data", []))
        for row in rows:
            cached[row["cve"].upper()] = row
        if rows:
            self._cache_write(cache_name, cached)
        result_rows = [cached[c] for c in cves if c in cached]
        score_date = result_rows[0].get("date", "?") if result_rows else date.today().isoformat()
        self.provenance["epss"] = f"FIRST EPSS (pontuação de {score_date})"
        return self._parse_epss(result_rows)

    @staticmethod
    def _parse_epss(rows: list[dict]) -> dict[str, tuple[float, float | None]]:
        out = {}
        for row in rows:
            try:
                pct = row.get("percentile")
                out[row["cve"].upper()] = (float(row["epss"]), float(pct) if pct not in (None, "") else None)
            except (KeyError, TypeError, ValueError):
                continue
        return out

    # ---------- NIST NVD ----------
    def nvd(self, cves: list[str]) -> dict[str, NvdEntry]:
        if not cves:
            return {}
        if self.offline_dir is not None:
            data = self._offline("nvd.json") or {}
            self.provenance["nvd"] = "NIST NVD (arquivo local)"
            return {item["cve"]["id"].upper(): parse_nvd_cve(item["cve"]) for item in data.get("vulnerabilities", [])}

        out: dict[str, NvdEntry] = {}
        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
        # Limite público: 5 req / 30 s sem chave; 50 req / 30 s com chave.
        pause = 0.6 if self.nvd_api_key else 6.0
        todo = []
        for cve in cves:
            cached = self._cache_read(f"nvd-{cve}.json", NVD_TTL)
            if cached is not None:
                out[cve] = parse_nvd_cve(cached)
            else:
                todo.append(cve)
        if todo and not self.nvd_api_key and len(todo) > 5:
            log(
                f"[vulnprio] consultando {len(todo)} CVEs no NVD sem chave de API "
                f"(~{int(len(todo) * pause)} s). Defina NVD_API_KEY para acelerar."
            )
        for n, cve in enumerate(todo):
            if n:
                time.sleep(pause)
            try:
                payload = http_get_json(f"{NVD_URL}?{urllib.parse.urlencode({'cveId': cve})}", headers=headers)
            except SourceError as exc:
                log(f"[vulnprio] NVD: {cve} sem dados ({exc})")
                continue
            items = payload.get("vulnerabilities", [])
            if not items:
                continue
            self._cache_write(f"nvd-{cve}.json", items[0]["cve"])
            out[cve] = parse_nvd_cve(items[0]["cve"])
        self.provenance["nvd"] = f"NIST NVD API 2.0 (consulta em {date.today().isoformat()})"
        return out


# Preferência de versão de CVSS: 3.1 é a base mais difundida em scanners e SLAs;
# 4.0 entra quando é a única disponível.
_CVSS_KEYS = (
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV2", "2.0"),
)


def parse_nvd_cve(cve: dict) -> NvdEntry:
    metrics = cve.get("metrics", {}) or {}
    score = version = vector = None
    cna_score = cna_source = None
    for key, ver in _CVSS_KEYS:
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = [e for e in entries if e.get("type") == "Primary"]
        chosen = (primary or entries)[0]
        data = chosen.get("cvssData", {})
        score = data.get("baseScore")
        version = ver
        vector = data.get("vectorString")
        # Notas "Secondary" são do fabricante/CNA. Guardamos a maior, se for diferente.
        for entry in entries:
            if entry is chosen or entry.get("type") != "Secondary":
                continue
            other = entry.get("cvssData", {}).get("baseScore")
            if other is not None and other != score and (cna_score is None or other > cna_score):
                cna_score, cna_source = other, entry.get("source")
        break
    cwes: list[str] = []
    for weakness in cve.get("weaknesses", []) or []:
        for desc in weakness.get("description", []) or []:
            value = desc.get("value", "")
            if value.startswith("CWE-") and value not in cwes:
                cwes.append(value)
    description = None
    for desc in cve.get("descriptions", []) or []:
        if desc.get("lang") == "en":
            description = desc.get("value")
            break
    return NvdEntry(
        cvss=float(score) if score is not None else None,
        cvss_version=version,
        cvss_vector=vector,
        cwes=cwes,
        description=description,
        cvss_cna=float(cna_score) if cna_score is not None else None,
        cvss_cna_source=cna_source,
    )
