"""Module-level VEX for products whose NFs are separately versioned modules (free5GC).

Every versioned item in a BOM (umbrella release, NF modules, shared first-party modules, third-party
Go modules, the Go standard library, the gtp5g kernel module) is matched against
  * OSV ``affected`` ranges (exact Go module path + semver)  - preferred when present
  * NVD CPE configurations (cpe:2.3:a:free5gc:<product>, semver ordering)
  * description text, only when neither has data (version mentions; >=3.x = umbrella release)
and the affected items are mapped to the NFs that compile them in (go.mod requirements at source
level, Go build info at artifact level). Deployment VEX is derived from the artifact results of the
artifact each service is implemented by.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from . import cdx
from .nf import endpoint_relevant, interfaces_in_text, nfs_in_text
from .nvd import Vuln, VulnSource, merge_by_alias
from .osv import affected_for
from .vex import Options, _affect, _endpoints, _vex_bom, _vuln_entry
from .versions import (in_text_range, match_cpe_range_semver, parse_semver, range_from_text, semver_compare)

VER_IN_TEXT = re.compile(r"\bv?(\d+\.\d+\.\d+)\b")


@dataclass
class Item:
    ref: str
    module: str | None
    version: str
    cpes: list[str]
    nfs: set[str]
    kind: str                    # umbrella | nf | module | stdlib | kmod
    first_party: bool = False

    @property
    def semver(self) -> str:
        return self.version.lstrip("v")


@dataclass
class Result:
    vuln: Vuln
    state: str
    nfs: set[str] = field(default_factory=set)
    affects: list[tuple[str, str, str | None]] = field(default_factory=list)   # (ref, status, vers range)
    detail: str = ""
    fixed: list[str] = field(default_factory=list)
    justification: str | None = None


def items_of(bom: dict, profile) -> list[Item]:
    items: list[Item] = []
    mc = bom["metadata"].get("component", {})
    all_nfs = set()
    for c in cdx.iter_components(bom):
        nf = cdx.get_prop(c, "o5g:nf")
        if nf:
            all_nfs.add(nf)
    umb_v = cdx.get_prop(mc, "o5g:free5gc-version") or (mc.get("version") if cdx.get_prop(bom["metadata"], "o5g:layer") == "source" else None)
    if umb_v and umb_v != "unknown":
        items.append(Item(mc.get("bom-ref", "o5g:product"), "github.com/free5gc/free5gc", umb_v,
                          ["free5gc:free5gc"], set(all_nfs), "umbrella", True))
    for c in cdx.iter_components(bom):
        if c is mc:
            continue
        ver = c.get("version") or ""
        mod = cdx.get_prop(c, "o5g:go-module")
        cpes = cdx.get_props(c, "o5g:cpe-product")
        nf = cdx.get_prop(c, "o5g:nf")
        if not ver or ver == "unknown" or not (mod or cpes):
            continue
        if nf and c.get("type") == "application":
            items.append(Item(c["bom-ref"], mod, ver, cpes, {nf}, "nf", True))
        elif c.get("type") == "device-driver":
            items.append(Item(c["bom-ref"], None, ver, cpes, set(cdx.get_props(c, "o5g:used-by-nf")) or {"upf"}, "kmod", True))
        elif mod:
            users = set(cdx.get_props(c, "o5g:used-by-nf")) | set(cdx.get_props(c, "o5g:required-by-direct")) | \
                set(cdx.get_props(c, "o5g:required-by-indirect"))
            kind = "stdlib" if mod == "stdlib" else "module"
            items.append(Item(c["bom-ref"], mod, ver, cpes, users, kind, bool(cdx.get_prop(c, "o5g:first-party"))))
    return items


class ModuleVexEngine:
    def __init__(self, profile, source_bom: dict, vulns: VulnSource, opts: Options | None = None):
        self.profile = profile
        self.src = source_bom
        self.vs = vulns
        self.opts = opts or Options()
        self.stats: dict[str, dict[str, int]] = {}
        self._vuln_cache: dict[tuple, list[Vuln]] = {}
        self.artifact_results: dict[str, dict[str, Result]] = {}     # artifact serial -> vuln id -> Result

    # ------------------------------------------------------------------ data
    def vulns_for(self, items: list[Item]) -> list[Vuln]:
        key = tuple(sorted((i.module or "", i.version) for i in items))
        if key in self._vuln_cache:
            return self._vuln_cache[key]
        nvd = {v.id: v for v in self.vs.for_product(self.profile.key)}
        if self.opts.keyword_search:
            for v in self.vs.for_keyword(self.profile.key):
                if re.search(self.profile.key, v.description, re.I):
                    nvd.setdefault(v.id, v)
        osv = self.vs.go_vulns(sorted({(i.module, i.version if i.kind != "stdlib" else i.version)
                                       for i in items if i.module})) if self.vs.has_osv else []
        res = merge_by_alias([_copy(v) for v in nvd.values()], osv)
        self._vuln_cache[key] = res
        return res

    def _count(self, layer, state):
        self.stats.setdefault(layer, defaultdict(int))[state] += 1

    # ------------------------------------------------------------------ evaluation
    def evaluate(self, v: Vuln, items: list[Item]) -> Result | None:
        hits: list[tuple[Item, bool | None, str, str | None]] = []
        fixed: list[str] = []
        mentioned_first_party = False
        for a in v.osv_affected:
            if a["ecosystem"] != "Go":
                continue
            mentioned_first_party |= a["name"].startswith("github.com/free5gc/")
            fixed += a.get("fixed", [])
            for it in items:
                if it.module == a["name"]:
                    aff = affected_for(v, "Go", it.module, it.semver)
                    rng = _osv_range_str(a)
                    hits.append((it, aff, f"OSV {a['name']} {rng}", rng))
        if not any(h[2].startswith("OSV") for h in hits):
            for m in v.cpe_matches:
                vp = ":".join(m.get("criteria", "").split(":")[3:5]).lower()
                if not vp.startswith("free5gc:") and not any(vp in it.cpes for it in items):
                    continue
                mentioned_first_party |= vp.startswith("free5gc:")
                if m.get("versionEndExcluding"):
                    fixed.append(m["versionEndExcluding"])
                for it in items:
                    if vp in it.cpes and parse_semver(it.semver):
                        r = match_cpe_range_semver(it.semver, m)
                        hits.append((it, True if r is None else r, f"NVD cpe {vp}", _cpe_range_str(m)))
        structured = any(a["ecosystem"] == "Go" for a in v.osv_affected) or any(
            ":".join(m.get("criteria", "").split(":")[3:5]).lower().startswith("free5gc:") for m in v.cpe_matches)
        if not hits and structured:
            return Result(v, "absent") if mentioned_first_party else None
        if not hits and re.search(self.profile.key, v.description, re.I):
            mentioned_first_party = True
            hits += self._text_hits(v, items)
        if not hits:
            if mentioned_first_party:
                return Result(v, "absent")
            return None
        nfs_named = nfs_in_text(v.description, self.profile.nfs)
        affected = [h for h in hits if h[1] is True]
        res = Result(v, "", fixed=sorted(set(fixed), key=lambda x: (parse_semver(x.lstrip("v")) or (0,)), reverse=True))
        if affected:
            res.state = "exploitable"
            for it, _, basis, rng in affected:
                nfs = it.nfs if it.kind != "umbrella" else (nfs_named & it.nfs or it.nfs)
                res.nfs |= nfs
                res.affects.append((it.ref, "affected", rng))
            if any(it.kind == "umbrella" for it, *_ in affected):
                for it in items:
                    if it.kind == "nf" and nfs_named and next(iter(it.nfs)) in nfs_named:
                        res.affects.append((it.ref, "affected", None))
            res.detail = "; ".join(sorted({f"{it.module or it.cpes[0]}@{it.version} affected ({basis}) "
                                           f"-> NF(s): {', '.join(sorted(it.nfs if it.kind != 'umbrella' else res.nfs)) or '-'}"
                                           for it, _, basis, _ in affected}))
            unaffected = [h for h in hits if h[1] is False]
            if unaffected:
                res.detail += ". Not affected: " + ", ".join(sorted({f"{h[0].module or h[0].cpes[0]}@{h[0].version}"
                                                                     for h in unaffected}))
        elif all(h[1] is False for h in hits):
            if not mentioned_first_party and not self.opts.include_resolved:
                return None
            res.state = "resolved" if mentioned_first_party else "skip"
            res.affects = [(it.ref, "unaffected", rng) for it, _, _, rng in hits]
            res.detail = "Outside the affected range: " + ", ".join(sorted({f"{it.module or it.cpes[0]}@{it.version} "
                                                                          f"({basis})" for it, _, basis, _ in hits}))
        else:
            res.state = "in_triage"
            res.affects = [(it.ref, "unknown", rng) for it, _, _, rng in hits]
            res.nfs = set().union(*(it.nfs for it, *_ in hits))
            res.detail = "No usable version data: " + ", ".join(sorted({basis for _, _, basis, _ in hits}))
        syms = sorted({s for a in v.osv_affected for s in a.get("symbols", [])})
        if syms and res.state == "exploitable":
            res.detail += f". Vulnerable symbols: {', '.join(syms[:12])}{' ...' if len(syms) > 12 else ''}" \
                          f" (confirm call reachability with govulncheck -mode=binary)"
        return res if res.state != "skip" else None

    def _text_hits(self, v: Vuln, items: list[Item]):
        text = v.description
        rng = range_from_text(text)
        mentioned = VER_IN_TEXT.findall(text)
        if not rng and not mentioned:
            return [(it, None, "description (no version)", None) for it in items if it.kind == "umbrella"]
        nfs_named = nfs_in_text(text, self.profile.nfs)
        ver_ref = rng[1] if rng else mentioned[0]
        umbrella_scheme = (parse_semver(ver_ref) or (0,))[0] >= 3
        targets = [it for it in items if (it.kind == "umbrella" if umbrella_scheme else
                                          (it.kind == "nf" and next(iter(it.nfs)) in nfs_named))]
        out = []
        for it in targets:
            if rng:
                aff = in_text_range(it.semver, rng)
                desc = f"description text ({'<=' if rng[0] == 'le' else '<'}{rng[1]})"
                vr = f"vers:semver/{'<=' if rng[0] == 'le' else '<'}{rng[1]}"
            else:
                aff = any(semver_compare(it.semver, m) == 0 for m in mentioned)
                desc = f"description text (names only {', '.join(sorted(set(mentioned)))})"
                vr = "vers:semver/" + "|".join(sorted(set(mentioned)))
            out.append((it, aff, desc, vr))
        return out

    # ------------------------------------------------------------------ layers
    def product_vex(self) -> dict:
        items = items_of(self.src, self.profile)
        bom = _vex_bom(self.src, "source")
        n = 0
        for v in sorted(self.vulns_for(items), key=lambda v: v.id):
            r = self.evaluate(v, items)
            if not r or r.state == "absent":
                continue
            n += 1
            bom["vulnerabilities"].append(self._entry(r, n, self.src))
            self._count("product", r.state)
        return cdx.finalize(bom)

    def artifact_vex(self, art: dict) -> dict:
        items = items_of(art, self.profile)
        src_items = items_of(self.src, self.profile)
        bom = _vex_bom(art, "artifact")
        results: dict[str, Result] = {}
        n = 0
        for v in sorted(self.vulns_for(items + src_items), key=lambda v: v.id):
            r = self.evaluate(v, items)
            if r is None:
                continue
            if r.state == "absent":
                rs = self.evaluate(v, src_items)
                if not rs or rs.state not in ("exploitable", "in_triage"):
                    continue
                r = Result(v, "not_affected", justification="code_not_present",
                           affects=[(art["metadata"]["component"]["bom-ref"], "unaffected", None)],
                           detail=f"Affected at source level for NF(s) {', '.join(sorted(rs.nfs))}, but none of the "
                                  f"affected binaries/modules are present in this artifact.")
            results[v.id] = r
            n += 1
            bom["vulnerabilities"].append(self._entry(r, n, art))
            self._count("artifact", r.state)
        self.artifact_results[art["serialNumber"]] = results
        if self.opts.all_packages:
            from .vex import VexEngine
            helper = VexEngine.__new__(VexEngine)
            helper.vulns, helper.opts, helper.stats = self.vs, self.opts, self.stats
            comps = [c for c in art.get("components", []) if c.get("cpe") and cdx.get_prop(c, "o5g:package-manager")]
            VexEngine._third_party(helper, bom, art, comps, n, "artifact")
        return cdx.finalize(bom)

    def deployment_vex(self, dep: dict, artifact_vex: list[tuple[dict, dict]] | None = None) -> dict:
        bom = _vex_bom(dep, "deployment")
        protected = set(cdx.get_props(dep["metadata"]["component"], "o5g:protected-zone"))
        services: dict[str, list[dict]] = defaultdict(list)
        svc_art: dict[str, str] = {}
        for s in cdx.iter_services(dep):
            nf = cdx.get_prop(s, "o5g:nf")
            if not nf:
                continue
            services[nf].append(s)
            for er in s.get("externalReferences", []) or []:
                if er.get("type") == "bom" and "implemented" in er.get("comment", ""):
                    svc_art[s["bom-ref"]] = cdx.parse_bom_link(er["url"])[0]
        merged: dict[str, Result] = {}
        for serial, res in self.artifact_results.items():
            if svc_art and serial not in set(svc_art.values()):
                continue
            for vid, r in res.items():
                if vid not in merged:
                    merged[vid] = r
                else:
                    merged[vid].nfs |= r.nfs
        n = 0
        for vid, r in sorted(merged.items()):
            if r.state not in ("exploitable", "in_triage"):
                continue
            ifaces = interfaces_in_text(r.vuln.description)
            live = [s for nf in sorted(r.nfs) for s in services.get(nf, [])]
            base = r.detail.split(". Vulnerable symbols")[0] + "."
            if not live:
                n += 1
                e = _vuln_entry(r.vuln, n, "not_affected", base + f" Affected NF(s) {', '.join(sorted(r.nfs))} not deployed.",
                                [{"ref": cdx.link_to(dep, "o5g:deployment")}], justification="requires_configuration")
                bom["vulnerabilities"].append(e)
                self._count("deployment", "not_affected")
                continue
            groups: dict[tuple, dict] = {}
            for s in live:
                eps = _endpoints(s)
                relevant = [e for e in eps if not ifaces or endpoint_relevant(e["iface"], e["url"], ifaces)]
                kw: dict = {}
                if ifaces and not relevant:
                    state, kw = "not_affected", {"justification": "requires_configuration"}
                    det = f"{s['name']}: vulnerable interface(s) {', '.join(sorted(ifaces))} not configured."
                else:
                    relevant = relevant or eps
                    zones = sorted({e["zone"] for e in relevant})
                    expo = ", ".join(f"{e['iface']} {e['url']} [{e['zone']}{', authenticated' if e['auth'] else ''}]"
                                     for e in relevant)
                    if relevant and all(z in protected for z in zones):
                        state, kw = "not_affected", {"justification": "protected_at_perimeter"}
                        det = f"{s['name']}: reachable only from protected zone(s) {', '.join(zones)} ({expo})."
                    else:
                        state = r.state
                        if state == "exploitable":
                            kw = {"response": ["update"], "recommendation": _rec(r)}
                        det = f"{s['name']} exposes {expo}." if expo else f"{s['name']} (no listening endpoint)."
                g = groups.setdefault((state, kw.get("justification")), {"kw": kw, "d": [], "refs": []})
                g["d"].append(det)
                g["refs"].append(s["bom-ref"])
            for (state, _), g in sorted(groups.items()):
                n += 1
                bom["vulnerabilities"].append(_vuln_entry(r.vuln, n, state, base + " " + " ".join(g["d"]),
                                                          [{"ref": cdx.link_to(dep, x)} for x in g["refs"]], **g["kw"]))
                self._count("deployment", state)
        return cdx.finalize(bom)

    # ------------------------------------------------------------------ output
    def _entry(self, r: Result, n: int, subject: dict) -> dict:
        kw: dict = {}
        if r.state == "exploitable":
            kw = {"response": ["update"], "recommendation": _rec(r)}
        if r.justification:
            kw["justification"] = r.justification
        affects = []
        seen = set()
        for ref, status, rng in r.affects:
            if ref in seen:
                continue
            seen.add(ref)
            comp = cdx.find_ref(subject, ref) or {}
            a = _affect(subject, ref, comp.get("version"), status, rng)
            affects.append(a)
        return _vuln_entry(r.vuln, n, r.state, r.detail + ".", affects, **kw)


def _rec(r: Result) -> str | None:
    if not r.fixed:
        return None
    return f"Upgrade the affected module(s) to a fixed version (fixed in: {', '.join(r.fixed[:4])})."


def _osv_range_str(a: dict) -> str | None:
    parts = []
    for r in a.get("ranges", []):
        for e in r.get("events", []):
            for k, sym in (("introduced", ">="), ("fixed", "<"), ("last_affected", "<=")):
                if k in e and not (k == "introduced" and e[k] == "0"):
                    parts.append(f"{sym}{e[k]}")
    return ("vers:golang/" + "|".join(parts)) if parts else None


def _cpe_range_str(m: dict) -> str | None:
    parts = [f"{s}{m[k]}" for k, s in (("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
                                       ("versionEndIncluding", "<="), ("versionEndExcluding", "<")) if m.get(k)]
    if parts:
        return "vers:semver/" + "|".join(parts)
    cv = m.get("criteria", "").split(":")
    return f"vers:semver/{cv[5]}" if len(cv) > 5 and cv[5] not in ("*", "-") else None


def _copy(v: Vuln) -> Vuln:
    import copy
    return copy.deepcopy(v)
