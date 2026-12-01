"""JavaScript lockfiles -> CycloneDX: package-lock.json (v1-v3), yarn.lock (Berry v2+ and classic v1)."""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path

import yaml

from . import cdx
from .source import _npm_purl, build_webui_sbom  # noqa: F401  (package-lock handling lives there)


def _split_desc(desc: str) -> tuple[str, str]:
    """'@scope/name@npm:^1.0' -> ('@scope/name', 'npm:^1.0')"""
    desc = desc.strip().strip('"')
    i = desc.find("@", 1)
    return (desc[:i], desc[i + 1:]) if i > 0 else (desc, "")


def _sha512_from_checksum(cs: str | None) -> str | None:
    if not cs:
        return None
    hexpart = cs.split("/", 1)[-1]
    return hexpart if re.fullmatch(r"[0-9a-f]{128}", hexpart) else None


def parse_yarn_berry(text: str) -> tuple[dict[str, dict], dict[str, str]]:
    """Return (entries keyed by resolution, descriptor -> resolution)."""
    data = yaml.safe_load(text) or {}
    entries, index = {}, {}
    for key, val in data.items():
        if key == "__metadata" or not isinstance(val, dict):
            continue
        res = val.get("resolution") or key.split(",")[0].strip()
        entries[res] = val
        for desc in key.split(","):
            index[desc.strip()] = res
    return entries, index


def parse_yarn_v1(text: str) -> tuple[dict[str, dict], dict[str, str]]:
    entries, index = {}, {}
    cur, cur_key, sub = None, None, None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if indent == 0 and line.endswith(":"):
            descs = [d.strip().strip('"') for d in line[:-1].split(",")]
            name = _split_desc(descs[0])[0]
            cur = {"dependencies": {}, "_name": name}
            cur_key = descs[0]
            for d in descs:
                index[d] = cur_key
            entries[cur_key] = cur
            sub = None
        elif cur is not None and indent == 2:
            if line.endswith(":"):
                sub = line[:-1]
                continue
            sub = None
            k, _, v = line.partition(" ")
            cur[k] = v.strip().strip('"')
        elif cur is not None and indent >= 4 and sub in ("dependencies", "optionalDependencies"):
            k, _, v = line.partition(" ")
            cur["dependencies"][k.strip('"')] = v.strip().strip('"')
    return entries, index


def build_js_sbom(app_dir: str | Path, *, app_ref: str, app_name: str, version: str | None,
                  include_dev: bool = False, purl: str | None = None) -> dict | None:
    d = Path(app_dir)
    pkg = json.loads((d / "package.json").read_text()) if (d / "package.json").exists() else {}
    lock = d / "yarn.lock"
    app = {"type": "application", "bom-ref": app_ref, "name": app_name or pkg.get("name", "app"),
           "version": version or pkg.get("version", "0.0.0"), "description": f"{app_name} (JavaScript)"}
    if purl:
        app["purl"] = purl
    if (d / "package-lock.json").exists():
        b = build_webui_sbom(d.parent, version=version, include_dev=include_dev) if d.name == "webui" else None
        if b:
            return b
    if not lock.exists():
        return None
    text = lock.read_text(errors="replace")
    berry = "__metadata:" in text
    entries, index = parse_yarn_berry(text) if berry else parse_yarn_v1(text)
    bom = cdx.new_bom(app, lifecycle="pre-build", properties=cdx.props(layer="webui", lockfile="yarn-berry" if berry else "yarn-v1"))
    comps, refs = {}, {}

    def name_ver(res: str, e: dict) -> tuple[str, str]:
        if berry:
            n, r = _split_desc(res)
            return n, str(e.get("version", r.split(":")[-1]))
        return e.get("_name") or _split_desc(res)[0], str(e.get("version", ""))

    def resolve(dep: str, rng: str) -> str | None:
        for cand in (f"{dep}@{rng}", f"{dep}@npm:{rng}"):
            if cand in index:
                return index[cand]
        return None

    for res, e in entries.items():
        if berry and ("@workspace:" in res or e.get("linkType") == "soft"):
            continue
        n, v = name_ver(res, e)
        ref = cdx.safe_ref("npm", f"{n}@{v}")
        refs[res] = ref
        if ref in comps:
            continue
        c = {"type": "library", "bom-ref": ref, "name": n, "version": v, "purl": _npm_purl(n, v), "scope": "required"}
        h = _sha512_from_checksum(e.get("checksum")) if berry else None
        if not berry and str(e.get("integrity", "")).startswith("sha512-"):
            h = base64.b64decode(e["integrity"][7:]).hex()
        if h:
            c["hashes"] = [{"alg": "SHA-512", "content": h}]
        if e.get("resolved"):
            c["externalReferences"] = [{"type": "distribution", "url": e["resolved"]}]
        comps[ref] = c

    # reachability from the root (production dependencies unless include_dev)
    roots = dict(pkg.get("dependencies", {}))
    if include_dev:
        roots.update(pkg.get("devDependencies", {}))
    edges: dict[str, set[str]] = {}
    for res, e in entries.items():
        if res not in refs:
            continue
        for dn, dr in (e.get("dependencies") or {}).items():
            t = resolve(dn, str(dr))
            if t in refs:
                edges.setdefault(refs[res], set()).add(refs[t])
    top = {refs[t] for dn, dr in roots.items() for t in [resolve(dn, str(dr))] if t in refs}
    reach, stack = set(top), list(top)
    while stack:
        n = stack.pop()
        for m in edges.get(n, ()):
            if m not in reach:
                reach.add(m)
                stack.append(m)
    bom["components"] = sorted((c for r, c in comps.items() if r in reach), key=lambda c: c["bom-ref"])
    cdx.add_dependency(bom, app_ref, top)
    for n in reach:
        cdx.add_dependency(bom, n, edges.get(n, set()) & reach)
    return cdx.finalize(bom)
