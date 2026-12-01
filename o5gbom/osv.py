"""OSV (https://osv.dev) client and offline loader - the precise source for Go module vulnerabilities
(Go vulndb ``GO-*`` records, GHSA, incl. the Go standard library as package ``stdlib``).

Online: POST /v1/querybatch (package + version) then GET /v1/vulns/{id}; responses cached on disk.
Offline: ``--osv-file`` accepts OSV JSON files, directories of them, or the per-ecosystem ``all.zip``
export (e.g. https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip).
Matching is always done locally on the full records, so online and offline give identical results.
"""
from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable, Iterable

from . import __version__
from .nvd import Vuln
from .versions import osv_range_affected

OSV_URL = "https://api.osv.dev"


class OSVError(RuntimeError):
    pass


def to_vuln(rec: dict) -> Vuln:
    v = Vuln(id=rec["id"], description=(rec.get("details") or rec.get("summary") or "").strip(),
             published=rec.get("published"), modified=rec.get("modified"), source="OSV")
    if rec.get("summary") and rec.get("details") and rec["summary"] not in rec["details"]:
        v.description = f"{rec['summary']}. {rec['details']}".strip()
    v.aliases = list(rec.get("aliases") or [])
    v.osv_affected = []
    for a in rec.get("affected") or []:
        pkg = a.get("package") or {}
        v.osv_affected.append({"ecosystem": pkg.get("ecosystem", ""), "name": pkg.get("name", ""),
                               "ranges": a.get("ranges") or [], "versions": a.get("versions") or [],
                               "symbols": [s for imp in (a.get("ecosystem_specific") or {}).get("imports", [])
                                           for s in imp.get("symbols", [])],
                               "fixed": [e["fixed"] for r in a.get("ranges") or [] for e in r.get("events", [])
                                         if "fixed" in e]})
    for s in rec.get("severity") or []:
        method = {"CVSS_V4": "CVSSv4", "CVSS_V3": "CVSSv31" if "CVSS:3.1" in s.get("score", "") else "CVSSv3",
                  "CVSS_V2": "CVSSv2"}.get(s.get("type"))
        if method:
            v.ratings.append({"source": {"name": "OSV"}, "method": method, "vector": s.get("score", "")})
    sev = ((rec.get("database_specific") or {}).get("severity") or "").lower()
    if sev:
        v.ratings.append({"source": {"name": "GHSA"}, "method": "other",
                          "severity": {"moderate": "medium"}.get(sev, sev) if sev in
                          ("critical", "high", "moderate", "medium", "low") else "unknown"})
    for c in (rec.get("database_specific") or {}).get("cwe_ids", []) or []:
        if str(c).startswith("CWE-") and c[4:].isdigit():
            v.cwes.append(int(c[4:]))
    for r in rec.get("references") or []:
        tag = {"FIX": "Patch", "ADVISORY": "Vendor Advisory", "REPORT": "Issue Tracking"}.get(r.get("type"), r.get("type"))
        v.references.append({"url": r.get("url"), "tags": [tag]})
    return v


def affected_for(v: Vuln, ecosystem: str, name: str, version: str) -> bool | None:
    """True/False if the record covers (ecosystem, name); None if it does not mention the package."""
    hit = None
    for a in getattr(v, "osv_affected", []) or []:
        if a["ecosystem"].lower() != ecosystem.lower() or a["name"] != name:
            continue
        hit = bool(hit) or osv_range_affected(version, a["ranges"], a["versions"])
    return hit


def load_osv_files(paths: Iterable[str | Path]) -> dict[str, dict]:
    out: dict[str, dict] = {}

    def add(data):
        if isinstance(data, dict) and "id" in data and "affected" in data:
            out[data["id"]] = data
        elif isinstance(data, list):
            for d in data:
                add(d)
        elif isinstance(data, dict) and "vulns" in data:
            add(data["vulns"])

    for p in map(Path, paths):
        if p.is_dir():
            for f in sorted(p.rglob("*.json")):
                add(json.loads(f.read_text()))
        elif p.suffix == ".zip":
            with zipfile.ZipFile(p) as z:
                for n in z.namelist():
                    if n.endswith(".json"):
                        add(json.loads(z.read(n)))
        else:
            add(json.loads(p.read_text()))
    return out


class OSVClient:
    def __init__(self, *, base_url: str = OSV_URL, cache_dir: str | Path | None = None, cache_ttl: float = 86400,
                 timeout: float = 60, offline: bool = False, log: Callable[[str], None] | None = None,
                 sleep: Callable[[float], None] = time.sleep, max_retries: int = 4):
        self.base_url = base_url.rstrip("/")
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.cache_ttl, self.timeout, self.offline = cache_ttl, timeout, offline
        self.log = log or (lambda m: None)
        self._sleep, self.max_retries = sleep, max_retries
        self.requests_made = 0

    def _cached(self, key: str):
        if not self.cache_dir:
            return None
        f = self.cache_dir / (hashlib.sha256(key.encode()).hexdigest()[:32] + ".json")
        if f.exists() and (self.offline or time.time() - f.stat().st_mtime < self.cache_ttl):
            return json.loads(f.read_text())
        return None

    def _store(self, key: str, data) -> None:
        if self.cache_dir:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            (self.cache_dir / (hashlib.sha256(key.encode()).hexdigest()[:32] + ".json")).write_text(json.dumps(data))

    def _req(self, path: str, body: dict | None = None):
        key = path + json.dumps(body, sort_keys=True) if body else path
        hit = self._cached(key)
        if hit is not None:
            return hit
        if self.offline:
            raise OSVError(f"offline and no cached OSV response for {path}")
        data = json.dumps(body).encode() if body is not None else None
        delay = 2.0
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(self.base_url + path, data=data, method="POST" if data else "GET",
                                         headers={"Content-Type": "application/json",
                                                  "User-Agent": f"o5gbom/{__version__}"})
            self.requests_made += 1
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    out = json.loads(r.read().decode())
                    self._store(key, out)
                    return out
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return {}
                if e.code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                    self._sleep(delay)
                    delay *= 2
                    continue
                raise OSVError(f"OSV HTTP {e.code} for {path}") from e
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt < self.max_retries:
                    self._sleep(delay)
                    delay *= 2
                    continue
                raise OSVError(f"OSV unreachable: {e}") from e
        raise OSVError("OSV: retries exhausted")

    def query_batch(self, queries: list[tuple[str, str, str]]) -> dict[tuple[str, str, str], list[str]]:
        """queries: (ecosystem, name, version) -> vuln ids"""
        out: dict[tuple[str, str, str], list[str]] = {}
        pending = [(q, None) for q in queries]
        while pending:
            chunk, pending = pending[:1000], pending[1000:]
            body = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v,
                                 **({"page_token": t} if t else {})} for (e, n, v), t in chunk]}
            res = self._req("/v1/querybatch", body).get("results", [])
            for (q, _), r in zip(chunk, res):
                out.setdefault(q, []).extend(x["id"] for x in r.get("vulns", []) or [])
                if r.get("next_page_token"):
                    pending.append((q, r["next_page_token"]))
        return out

    def get(self, vid: str) -> dict:
        return self._req(f"/v1/vulns/{vid}")
