"""NVD CVE API 2.0 client (optional) and offline CVE loading.

* API key: ``--nvd-api-key`` or ``NVD_API_KEY``. Without a key NVD allows 5 requests / 30 s,
  with a key 50 / 30 s; the client enforces a rolling window and backs off on 403/429/5xx.
* Responses are cached on disk (default TTL 24 h), so repeated runs are cheap and can work offline.
* Offline mode: load NVD 2.0 JSON files (an API response, a list of ``{"cve": ...}`` items,
  or a directory of such files) with :func:`load_cve_files`.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from . import __version__

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
WINDOW_S = 30.0


@dataclass
class Vuln:
    id: str
    description: str = ""
    published: str | None = None
    modified: str | None = None
    status: str | None = None
    cwes: list[int] = field(default_factory=list)
    ratings: list[dict] = field(default_factory=list)
    cpe_matches: list[dict] = field(default_factory=list)   # flattened vulnerable cpeMatch entries
    references: list[dict] = field(default_factory=list)
    source: str = "NVD"
    aliases: list[str] = field(default_factory=list)
    osv_affected: list[dict] = field(default_factory=list)   # OSV 'affected' entries (Go modules etc.)

    @property
    def url(self) -> str:
        return vuln_url(self.id)

    def matches_product(self, vendor_product: str) -> list[dict]:
        pref = "cpe:2.3:a:" + vendor_product.lower() + ":"
        return [m for m in self.cpe_matches if m.get("criteria", "").lower().startswith(pref)]


def vuln_url(vid: str) -> str:
    if vid.startswith("CVE-"):
        return f"https://nvd.nist.gov/vuln/detail/{vid}"
    if vid.startswith("GHSA-"):
        return f"https://github.com/advisories/{vid}"
    if vid.startswith("GO-"):
        return f"https://pkg.go.dev/vuln/{vid}"
    return f"https://osv.dev/vulnerability/{vid}"


_METHODS = {"cvssMetricV40": "CVSSv4", "cvssMetricV31": "CVSSv31", "cvssMetricV30": "CVSSv3", "cvssMetricV2": "CVSSv2"}


def parse_cve(item: dict) -> Vuln:
    cve = item.get("cve", item)
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    v = Vuln(id=cve["id"], description=desc, published=cve.get("published"), modified=cve.get("lastModified"),
             status=cve.get("vulnStatus"))
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            val = d.get("value", "")
            if val.startswith("CWE-") and val[4:].isdigit() and int(val[4:]) not in v.cwes:
                v.cwes.append(int(val[4:]))
    for key, method in _METHODS.items():
        for m in cve.get("metrics", {}).get(key, []):
            data = m.get("cvssData", {})
            sev = (data.get("baseSeverity") or m.get("baseSeverity") or "unknown").lower()
            r = {"source": {"name": m.get("source", "NVD")}, "method": method}
            if data.get("baseScore") is not None:
                r["score"] = data["baseScore"]
            if sev in ("critical", "high", "medium", "low", "info", "none", "unknown"):
                r["severity"] = sev
            if data.get("vectorString"):
                r["vector"] = data["vectorString"]
            v.ratings.append(r)
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch", []):
                if m.get("vulnerable"):
                    v.cpe_matches.append(m)
    for r in cve.get("references", []):
        v.references.append({"url": r.get("url"), "tags": r.get("tags", [])})
    return v


def load_cve_files(paths: Iterable[str | Path]) -> dict[str, Vuln]:
    out: dict[str, Vuln] = {}
    files: list[Path] = []
    for p in map(Path, paths):
        files += sorted(p.rglob("*.json")) if p.is_dir() else [p]
    for f in files:
        data = json.loads(f.read_text())
        items = data.get("vulnerabilities") if isinstance(data, dict) else data
        if isinstance(data, dict) and "cve" in data:
            items = [data]
        for it in items or []:
            v = parse_cve(it)
            out[v.id] = v
    return out


class NVDError(RuntimeError):
    pass


class NVDClient:
    def __init__(self, api_key: str | None = None, *, cache_dir: str | Path | None = None, base_url: str = NVD_URL,
                 cache_ttl: float = 86400, timeout: float = 60, max_retries: int = 6, offline: bool = False,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                 log: Callable[[str], None] | None = None):
        self.api_key = api_key or os.environ.get("NVD_API_KEY") or None
        self.base_url = base_url
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.cache_ttl = cache_ttl
        self.timeout = timeout
        self.max_retries = max_retries
        self.offline = offline
        self.limit = 50 if self.api_key else 5
        self._win: deque[float] = deque()
        self._sleep, self._clock = sleep, clock
        self.log = log or (lambda m: None)
        self.requests_made = 0

    # ------------------------------------------------------------ plumbing
    def _throttle(self) -> None:
        now = self._clock()
        while self._win and now - self._win[0] >= WINDOW_S:
            self._win.popleft()
        if len(self._win) >= self.limit:
            wait = WINDOW_S - (now - self._win[0]) + 0.5
            self.log(f"NVD rate limit: sleeping {wait:.1f}s")
            self._sleep(wait)
            return self._throttle()
        self._win.append(self._clock())

    def _cache_file(self, params: dict) -> Path | None:
        if not self.cache_dir:
            return None
        key = hashlib.sha256(json.dumps(params, sort_keys=True).encode()).hexdigest()[:32]
        return self.cache_dir / f"{key}.json"

    def _get(self, params: dict) -> dict:
        url = self.base_url + "?" + urllib.parse.urlencode(params, safe=":*")
        headers = {"User-Agent": f"o5gbom/{__version__}"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        delay = 6.0
        for attempt in range(self.max_retries + 1):
            self._throttle()
            self.requests_made += 1
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=self.timeout) as r:
                    return json.loads(r.read().decode())
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return {"vulnerabilities": [], "totalResults": 0}
                if e.code in (403, 429, 500, 502, 503, 504) and attempt < self.max_retries:
                    ra = e.headers.get("Retry-After") if e.headers else None
                    wait = float(ra) if ra and ra.isdigit() else delay
                    self.log(f"NVD HTTP {e.code}; retry in {wait:.0f}s")
                    self._sleep(wait)
                    delay = min(delay * 2, 120)
                    continue
                msg = e.headers.get("message") if e.headers else ""
                raise NVDError(f"NVD HTTP {e.code} for {params}: {msg or e.reason}") from e
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt < self.max_retries:
                    self.log(f"NVD network error {e}; retry in {delay:.0f}s")
                    self._sleep(delay)
                    delay = min(delay * 2, 120)
                    continue
                raise NVDError(f"NVD unreachable: {e}") from e
        raise NVDError("NVD: retries exhausted")

    def query(self, **params) -> list[Vuln]:
        params = {k: v for k, v in params.items() if v is not None}
        cf = self._cache_file(params)
        if cf and cf.exists() and (self.offline or time.time() - cf.stat().st_mtime < self.cache_ttl):
            return [parse_cve(x) for x in json.loads(cf.read_text())]
        if self.offline:
            raise NVDError(f"offline and no cached NVD response for {params}")
        items, start, total = [], 0, None
        while total is None or start < total:
            page = self._get({**params, "resultsPerPage": 2000, "startIndex": start})
            batch = page.get("vulnerabilities", [])
            items += batch
            total = page.get("totalResults", len(items))
            start += page.get("resultsPerPage", len(batch)) or len(batch)
            if not batch:
                break
        if cf:
            cf.parent.mkdir(parents=True, exist_ok=True)
            cf.write_text(json.dumps(items))
        return [parse_cve(x) for x in items]

    # ------------------------------------------------------------ convenience
    def by_product(self, vendor_product: str) -> list[Vuln]:
        return self.query(virtualMatchString=f"cpe:2.3:a:{vendor_product}")

    def by_keyword(self, keyword: str) -> list[Vuln]:
        return self.query(keywordSearch=keyword)

    def by_id(self, cve_id: str) -> list[Vuln]:
        return self.query(cveId=cve_id)


class VulnSource:
    """Combines offline files, the live NVD API and (optionally) OSV behind one interface."""

    def __init__(self, client: NVDClient | None = None, offline: dict[str, Vuln] | None = None,
                 osv_client=None, osv_offline: dict[str, dict] | None = None):
        self.client = client
        self.offline = offline or {}
        self.osv_client = osv_client
        self.osv_offline = osv_offline or {}
        self._product_cache: dict[str, list[Vuln]] = {}
        self._osv_index: dict[str, list[dict]] | None = None
        self.errors: list[str] = []

    @property
    def has_osv(self) -> bool:
        return bool(self.osv_client or self.osv_offline)

    def go_vulns(self, packages: list[tuple[str, str]]) -> list[Vuln]:
        """OSV records (as Vuln) relevant to the given Go (module, version) pairs."""
        from . import osv as _osv
        recs: dict[str, dict] = {}
        if self.osv_offline:
            if self._osv_index is None:
                self._osv_index = {}
                for r in self.osv_offline.values():
                    for a in r.get("affected") or []:
                        pk = a.get("package") or {}
                        if pk.get("ecosystem") == "Go":
                            self._osv_index.setdefault(pk.get("name"), []).append(r)
            for name, _ in packages:
                for r in self._osv_index.get(name, []):
                    recs[r["id"]] = r
        if self.osv_client:
            try:
                ids = self.osv_client.query_batch([("Go", n, v) for n, v in packages if v and v != "unknown"])
                for vid in sorted({i for lst in ids.values() for i in lst}):
                    if vid not in recs:
                        rec = self.osv_client.get(vid)
                        if rec:
                            recs[vid] = rec
            except _osv.OSVError as e:
                self.errors.append(str(e))
        return [_osv.to_vuln(r) for r in recs.values()]

    def for_product(self, vendor_product: str) -> list[Vuln]:
        if vendor_product in self._product_cache:
            return self._product_cache[vendor_product]
        found = {v.id: v for v in self.offline.values() if v.matches_product(vendor_product)}
        if self.client:
            try:
                for v in self.client.by_product(vendor_product):
                    found[v.id] = v
            except NVDError as e:
                self.errors.append(str(e))
        res = sorted(found.values(), key=lambda v: v.id)
        self._product_cache[vendor_product] = res
        return res

    def for_keyword(self, keyword: str) -> list[Vuln]:
        found = {v.id: v for v in self.offline.values() if keyword.lower() in v.description.lower()}
        if self.client:
            try:
                for v in self.client.by_keyword(keyword):
                    found[v.id] = v
            except NVDError as e:
                self.errors.append(str(e))
        return sorted(found.values(), key=lambda v: v.id)


def merge_by_alias(nvd_vulns: list[Vuln], osv_vulns: list[Vuln]) -> list[Vuln]:
    """Merge OSV records into NVD records sharing a CVE alias; OSV-only records are keyed by their
    CVE alias when they have one (so IDs line up with scanners), else by GHSA / GO id."""
    by_id: dict[str, Vuln] = {v.id: v for v in nvd_vulns}
    for o in osv_vulns:
        cves = [a for a in o.aliases if a.startswith("CVE-")]
        target = next((by_id[c] for c in cves if c in by_id), None)
        if target is None and o.id in by_id:
            target = by_id[o.id]
        if target is not None:
            target.osv_affected += o.osv_affected
            target.aliases = sorted(set(target.aliases) | {o.id, *o.aliases} - {target.id})
            if not target.ratings:
                target.ratings = o.ratings
            if not target.description:
                target.description = o.description
            seen = {r["url"] for r in target.references}
            target.references += [r for r in o.references if r["url"] not in seen]
            if o.id not in target.source:
                target.source = f"{target.source}+OSV"
            continue
        primary = cves[0] if cves else next((a for a in o.aliases if a.startswith("GHSA-")), o.id)
        o.aliases = sorted({o.id, *o.aliases} - {primary})
        o.id = primary
        by_id[primary] = o
    return list(by_id.values())
