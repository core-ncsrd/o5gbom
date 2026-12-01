"""VEX generation at three levels, each a CycloneDX VEX BOM whose ``affects`` point (BOM-Link)
into the subject BOM:

product   -> source SBOM  : version range + which NFs/libraries contain the vulnerable code
artifact  -> artifact SBOM: is the vulnerable binary shipped? distro backport caveats; 3rd-party libs
deployment-> deployment BOM: is the NF running, is the vulnerable interface configured / exposed?

States follow CycloneDX's VEX mapping: affected -> ``exploitable``, fixed -> ``resolved``,
under investigation -> ``in_triage``, not affected -> ``not_affected`` + justification.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from . import cdx
from .nf import NFS, endpoint_relevant, interfaces_in_text, nfs_in_text, source_paths_in_text
from .nvd import Vuln, VulnSource
from .versions import compare, has_distro_revision, in_text_range, match_cpe_range, range_from_text

O5G_CPE = "open5gs:open5gs"

FUNC_LIB_PREFIX = [
    (re.compile(r"\bogs_pfcp_"), "lib/pfcp"), (re.compile(r"\bogs_sbi_"), "lib/sbi"),
    (re.compile(r"\bogs_gtp[12]?_"), "lib/gtp"), (re.compile(r"\bogs_nas_"), "lib/nas"),
    (re.compile(r"\bogs_ngap_"), "lib/ngap"), (re.compile(r"\bogs_s1ap_"), "lib/s1ap"),
    (re.compile(r"\bogs_diam_"), "lib/diameter"), (re.compile(r"\bogs_dbi_"), "lib/dbi"),
    (re.compile(r"\bogs_(?:sock|tlv|pkbuf|poll|timer)"), "lib/core"), (re.compile(r"\bogs_crypt|\bogs_kdf"), "lib/crypt"),
]
FUNC_NF_PREFIX = re.compile(r"\b(" + "|".join(sorted(NFS, key=len, reverse=True)) + r")_[a-z0-9_]+", re.I)
EXTRA_NF_HINTS = [(re.compile(r"\bgmm_|\bnamf_|\bngap_build|\bngap_handle"), "amf"),
                  (re.compile(r"\bemm_|\besm_|\bs1ap_build|\bs1ap_handle"), "mme")]
C_FUNC = re.compile(r"\b([a-zA-Z][a-zA-Z0-9]*_[a-zA-Z0-9_]{2,})\b")


# ----------------------------------------------------------------------------- scope
@dataclass
class Scope:
    nfs: set[str] = field(default_factory=set)
    libs: set[str] = field(default_factory=set)        # source bom-refs of internal libraries
    ifaces: set[str] = field(default_factory=set)
    evidence: list[str] = field(default_factory=list)
    precise: bool = True


class SourceModel:
    def __init__(self, source_bom: dict):
        self.bom = source_bom
        self.version = source_bom["metadata"]["component"].get("version")
        self.lib_dir: dict[str, str] = {}
        self.nfs: dict[str, str] = {}
        for c in cdx.iter_components(source_bom):
            if c.get("bom-ref", "").startswith("o5g:lib:"):
                d = cdx.get_prop(c, "o5g:source-dir")
                if d:
                    self.lib_dir[d] = c["bom-ref"]
            nf = cdx.get_prop(c, "o5g:nf")
            if nf:
                self.nfs[nf] = c["bom-ref"]
        deps = {d["ref"]: d.get("dependsOn", []) for d in source_bom.get("dependencies", [])}
        self.users: dict[str, set[str]] = defaultdict(set)
        for nf, ref in self.nfs.items():
            stack, seen = [ref], set()
            while stack:
                n = stack.pop()
                for d in deps.get(n, []):
                    if d not in seen:
                        seen.add(d)
                        self.users[d].add(nf)
                        stack.append(d)

    def libs_for_dir(self, d: str) -> set[str]:
        d = d.rstrip("/")
        best = [x for x in self.lib_dir if d == x or d.startswith(x + "/")]
        if best:
            return {self.lib_dir[max(best, key=len)]}
        return {r for x, r in self.lib_dir.items() if x.startswith(d + "/")}

    def scope_of(self, v: Vuln) -> Scope:
        text = v.description
        sc = Scope(ifaces=interfaces_in_text(text))
        for p in source_paths_in_text(text):
            parts = p.split("/")
            if parts[0] == "src" and len(parts) > 1 and parts[1] in NFS:
                sc.nfs.add(parts[1])
                sc.evidence.append(f"path {p}")
            elif parts[0] == "lib":
                d = "/".join(parts[:-1]) if "." in parts[-1] else p
                libs = self.libs_for_dir(d)
                if libs:
                    sc.libs |= libs
                    sc.evidence.append(f"path {p}")
        for rx, d in FUNC_LIB_PREFIX:
            if rx.search(text):
                libs = self.libs_for_dir(d)
                if libs - sc.libs:
                    sc.libs |= libs
                    sc.evidence.append(f"function prefix {rx.pattern.strip(chr(92) + 'b')}")
        for m in FUNC_NF_PREFIX.finditer(text):
            nf = m.group(1).lower()
            if nf in NFS and nf not in sc.nfs:
                sc.nfs.add(nf)
                sc.evidence.append(f"function {m.group(0)}")
        for rx, nf in EXTRA_NF_HINTS:
            if rx.search(text) and nf not in sc.nfs:
                sc.nfs.add(nf)
                sc.evidence.append(f"function hint -> {nf}")
        named = nfs_in_text(text)
        if named - sc.nfs:
            sc.evidence.append("NF named in text: " + ", ".join(sorted(named - sc.nfs)))
        sc.nfs |= named
        for lib in sc.libs:
            sc.nfs |= self.users.get(lib, set())
        sc.nfs &= set(self.nfs) or set(NFS)
        if not sc.nfs:
            sc.nfs = set(self.nfs) or set(NFS)
            sc.precise = False
            sc.evidence.append("no NF/library evidence: all NFs assumed")
        return sc


# ----------------------------------------------------------------------------- version logic
@dataclass
class VersionVerdict:
    affected: bool | None
    basis: str
    vers_range: str | None = None
    fixed: str | None = None


def _vers(matches: list[dict]) -> str | None:
    rs = []
    for m in matches:
        parts = []
        if m.get("versionStartIncluding"):
            parts.append(">=" + m["versionStartIncluding"])
        if m.get("versionStartExcluding"):
            parts.append(">" + m["versionStartExcluding"])
        if m.get("versionEndIncluding"):
            parts.append("<=" + m["versionEndIncluding"])
        if m.get("versionEndExcluding"):
            parts.append("<" + m["versionEndExcluding"])
        if parts:
            rs.append("|".join(parts))
        else:
            cv = m.get("criteria", "").split(":")
            if len(cv) > 5 and cv[5] not in ("*", "-"):
                rs.append(cv[5])
    return ("vers:generic/" + "|".join(rs)) if rs else None


def verdict(v: Vuln, vendor_product: str, version: str | None) -> VersionVerdict:
    ms = v.matches_product(vendor_product)
    fixed = None
    for m in ms:
        if m.get("versionEndExcluding"):
            fixed = m["versionEndExcluding"] if not fixed or compare(m["versionEndExcluding"], fixed) > 0 else fixed
    if ms:
        if not version:
            return VersionVerdict(None, "NVD CPE ranges (no version known)", _vers(ms), fixed)
        res = [match_cpe_range(version, m) for m in ms]
        if any(r is True for r in res):
            return VersionVerdict(True, "NVD CPE configuration", _vers(ms), fixed)
        if any(r is False for r in res):
            return VersionVerdict(False, "NVD CPE configuration", _vers(ms), fixed)
        if all(r is None for r in res):
            return VersionVerdict(True, "NVD CPE (all versions)", _vers(ms), fixed)
    rng = range_from_text(v.description)
    if rng:
        vr = f"vers:generic/{'<=' if rng[0] == 'le' else '<'}{rng[1]}"
        if rng[0] == "lt":
            fixed = rng[1]
        if not version:
            return VersionVerdict(None, "description text (no version known)", vr, fixed)
        return VersionVerdict(in_text_range(version, rng), "description text (no NVD CPE data)", vr, fixed)
    return VersionVerdict(None, "no version information")


# ----------------------------------------------------------------------------- output helpers
def _vuln_entry(v: Vuln, n: int, state: str, detail: str, affects: list[dict], *, justification: str | None = None,
                response: list[str] | None = None, recommendation: str | None = None) -> dict:
    e = {"bom-ref": f"vex:{v.id}:{n}", "id": v.id, "source": {"name": v.source, "url": v.url}}
    if v.aliases:
        from .nvd import vuln_url
        e["references"] = [{"id": a, "source": {"name": "OSV" if a.startswith("GO-") else
                                                 "GitHub" if a.startswith("GHSA-") else "NVD", "url": vuln_url(a)}}
                           for a in v.aliases]
    if v.ratings:
        e["ratings"] = v.ratings
    if v.cwes:
        e["cwes"] = v.cwes
    if v.description:
        e["description"] = v.description
    adv = [r["url"] for r in v.references if r.get("url") and
           set(r.get("tags") or []) & {"Patch", "Vendor Advisory", "Issue Tracking", "Third Party Advisory"}][:5]
    if adv:
        e["advisories"] = [{"url": u} for u in adv]
    if v.published:
        e["published"] = _ts(v.published)
    if v.modified:
        e["updated"] = _ts(v.modified)
    if recommendation:
        e["recommendation"] = recommendation
    a = {"state": state, "detail": detail, "firstIssued": cdx.utcnow(), "lastUpdated": cdx.utcnow()}
    if justification:
        a["justification"] = justification
    if response:
        a["response"] = response
    e["analysis"] = a
    e["affects"] = affects
    return e


def _ts(s: str) -> str:
    s = s.split(".")[0]
    return s if s.endswith("Z") else s + "Z"


def _vex_bom(subject: dict, layer: str) -> dict:
    mc = subject["metadata"]["component"]
    meta = {"type": mc["type"], "bom-ref": "vex:subject", "name": mc["name"], "version": mc.get("version", "unknown"),
            "externalReferences": [{"type": "bom", "url": cdx.link_to(subject), "comment": f"{layer} BOM this VEX applies to"}]}
    return cdx.new_bom(meta, lifecycle="operations", properties=cdx.props(layer=f"vex-{layer}"))


def _affect(subject: dict, ref: str, version: str | None, status: str, vr: str | None = None) -> dict:
    a = {"ref": cdx.link_to(subject, ref)}
    vs = []
    if version:
        vs.append({"version": version, "status": status})
    if vr and status == "affected":
        vs.append({"range": vr, "status": "affected"})
    if vs:
        a["versions"] = vs
    return a


def _recommend(vv: VersionVerdict, product: str) -> str | None:
    return f"Upgrade {product} to {vv.fixed} or later." if vv.fixed else None


# ----------------------------------------------------------------------------- engine
@dataclass
class Options:
    include_resolved: bool = True
    trust_symbol_reachability: bool = False
    all_packages: bool = False        # third-party analysis beyond the Open5GS runtime closure
    keyword_search: bool = True       # also pick up Open5GS CVEs that have no CPE data yet


class VexEngine:
    def __init__(self, source_bom: dict, vulns: VulnSource, opts: Options | None = None):
        self.src = SourceModel(source_bom)
        self.vulns = vulns
        self.opts = opts or Options()
        self._o5g: list[Vuln] | None = None
        self.stats: dict[str, dict[str, int]] = {}

    def open5gs_vulns(self) -> list[Vuln]:
        if self._o5g is None:
            found = {v.id: v for v in self.vulns.for_product(O5G_CPE)}
            if self.opts.keyword_search:
                for v in self.vulns.for_keyword("open5gs"):
                    if re.search(r"open5gs", v.description, re.I):
                        found.setdefault(v.id, v)
            self._o5g = sorted(found.values(), key=lambda v: v.id)
        return self._o5g

    def _count(self, layer: str, state: str):
        self.stats.setdefault(layer, defaultdict(int))[state] += 1

    # ------------------------------------------------------------------ product
    def product_vex(self) -> dict:
        bom = _vex_bom(self.src.bom, "source")
        n = 0
        version = self.src.version
        for v in self.open5gs_vulns():
            sc = self.src.scope_of(v)
            vv = verdict(v, O5G_CPE, version)
            refs = sorted({self.src.nfs[x] for x in sc.nfs if x in self.src.nfs} | sc.libs)
            base = (f"Version basis: {vv.basis}" + (f" ({vv.vers_range})" if vv.vers_range else "") +
                    f". Scope: {', '.join(sorted(sc.nfs))}" + ("" if sc.precise else " (imprecise)") +
                    (f"; evidence: {'; '.join(sc.evidence)}" if sc.evidence else "") +
                    (f". Interfaces: {', '.join(sorted(sc.ifaces))}" if sc.ifaces else ""))
            if vv.affected is True:
                state, kw = "exploitable", {"response": ["update"] if vv.fixed else None,
                                            "recommendation": _recommend(vv, "Open5GS")}
                status = "affected"
            elif vv.affected is False:
                if not self.opts.include_resolved:
                    continue
                state, kw, status = "resolved", {}, "unaffected"
                base = f"Open5GS {version} is outside the affected range. " + base
            else:
                state, kw, status = "in_triage", {}, "unknown"
            n += 1
            bom["vulnerabilities"].append(_vuln_entry(
                v, n, state, base, [_affect(self.src.bom, r, version, status, vv.vers_range) for r in refs], **kw))
            self._count("product", state)
        n = self._third_party(bom, self.src.bom, [c for c in cdx.iter_components(self.src.bom)
                                                  if c.get("cpe") and c.get("bom-ref") != "o5g:product"], n, "product")
        return cdx.finalize(bom)

    # ------------------------------------------------------------------ artifact
    def artifact_vex(self, art: dict) -> dict:
        bom = _vex_bom(art, "artifact")
        version = cdx.get_prop(art["metadata"]["component"], "o5g:open5gs-version")
        nf_refs: dict[str, str] = {}
        lib_refs: dict[str, str] = {}     # source lib ref -> artifact ELF ref
        pkg_version: dict[str, str] = {}
        for c in art.get("components", []):
            for e in c.get("components", []) or []:
                pkg_version[e["bom-ref"]] = c.get("version", "")
        for c in cdx.iter_components(art):
            nf = cdx.get_prop(c, "o5g:nf")
            if nf and c["type"] == "application":
                nf_refs[nf] = c["bom-ref"]
            for er in c.get("externalReferences", []) or []:
                if er.get("type") == "bom" and "#" in er.get("url", ""):
                    sref = cdx.parse_bom_link(er["url"])[2]
                    if sref and sref.startswith("o5g:lib:"):
                        lib_refs[sref] = c["bom-ref"]
        backport = any(has_distro_revision(pkg_version.get(r)) for r in nf_refs.values())
        n = 0
        for v in self.open5gs_vulns():
            sc = self.src.scope_of(v)
            vv = verdict(v, O5G_CPE, version)
            present = {nf: nf_refs[nf] for nf in sc.nfs if nf in nf_refs}
            absent = sorted(sc.nfs - set(present))
            refs = sorted(set(present.values()) | {lib_refs[l] for l in sc.libs if l in lib_refs})
            detail = (f"Open5GS {version}; version basis: {vv.basis}" + (f" ({vv.vers_range})" if vv.vers_range else "") +
                      f". Vulnerable code scope: {', '.join(sorted(sc.nfs))}" + ("" if sc.precise else " (imprecise)") + ".")
            kw: dict = {}
            if vv.affected is False:
                if not self.opts.include_resolved:
                    continue
                state, status = "resolved", "unaffected"
                refs = refs or [art["metadata"]["component"]["bom-ref"]]
            elif not present and sc.precise:
                state, status, kw = "not_affected", "unaffected", {"justification": "code_not_present"}
                detail += f" None of the affected NF binaries ({', '.join(absent)}) are shipped in this artifact."
                refs = refs or [art["metadata"]["component"]["bom-ref"]]
            elif vv.affected is True:
                if backport:
                    state, status = "in_triage", "unknown"
                    detail += " Version is in range, but the package carries a distro revision: check whether the fix was backported."
                else:
                    state, status = "exploitable", "affected"
                    kw = {"response": ["update"] if vv.fixed else None, "recommendation": _recommend(vv, "Open5GS")}
                if absent:
                    detail += f" Not shipped here: {', '.join(absent)}."
            else:
                state, status = "in_triage", "unknown"
            if not refs:
                refs = [art["metadata"]["component"]["bom-ref"]]
            n += 1
            bom["vulnerabilities"].append(_vuln_entry(
                v, n, state, detail, [_affect(art, r, version, status, vv.vers_range) for r in refs], **kw))
            self._count("artifact", state)
        comps = [c for c in cdx.iter_components(art) if c.get("cpe") and not cdx.get_prop(c, "o5g:nf")
                 and not c.get("name", "").startswith(("open5gs", "libogs"))
                 and (self.opts.all_packages or cdx.get_prop(c, "o5g:runtime-closure") == "true")]
        self._third_party(bom, art, comps, n, "artifact")
        return cdx.finalize(bom)

    # ------------------------------------------------------------------ third party
    def _third_party(self, bom: dict, subject: dict, comps: list[dict], n: int, layer: str) -> int:
        groups: dict[tuple, dict] = {}
        for c in comps:
            vps = cdx.get_props(c, "o5g:cpe-product") or ([":".join(c["cpe"].split(":")[3:5])] if c.get("cpe") else [])
            uv = cdx.get_prop(c, "o5g:upstream-version") or c.get("version")
            distro_rev = cdx.get_prop(c, "o5g:distro-revision") == "true"
            imported = set(cdx.get_props(c, "o5g:imported-symbol"))
            for vp in vps:
                for v in self.vulns.for_product(vp):
                    vv = verdict(v, vp, uv)
                    if vv.affected is not True:
                        continue
                    named = {f for f in C_FUNC.findall(v.description) if not f.lower().startswith(("cve_", "use_"))}
                    hit = named & imported
                    detail = f"{c['name']} {c.get('version')} (upstream {uv}) in {vv.vers_range or 'affected range'} for {vp}."
                    state, kw = "exploitable", {"response": ["update"], "recommendation": _recommend(vv, c["name"])}
                    if distro_rev:
                        state, kw = "in_triage", {}
                        detail += " Distro package: verify against the distribution security tracker (fix may be backported)."
                    if named and imported:
                        if hit:
                            detail += f" Open5GS imports named function(s): {', '.join(sorted(hit))}."
                        else:
                            detail += (f" Named function(s) {', '.join(sorted(named))} are not imported by Open5GS ELF objects "
                                       f"(they may still be reached internally through other library APIs).")
                            if self.opts.trust_symbol_reachability:
                                state, kw = "not_affected", {"justification": "code_not_reachable"}
                    used = cdx.get_props(c, "o5g:used-by-nf")
                    if used:
                        detail += f" Loaded by NF(s): {', '.join(used)}."
                    key = (v.id, state, kw.get("justification"))
                    g = groups.setdefault(key, {"v": v, "state": state, "kw": kw, "details": [], "affects": []})
                    g["details"].append(detail)
                    status = "affected" if state == "exploitable" else ("unaffected" if state == "not_affected" else "unknown")
                    g["affects"].append(_affect(subject, c["bom-ref"], c.get("version"), status, vv.vers_range))
        for (vid, state, _), g in sorted(groups.items()):
            n += 1
            bom["vulnerabilities"].append(_vuln_entry(g["v"], n, state, " ".join(dict.fromkeys(g["details"])),
                                                      g["affects"], **g["kw"]))
            self._count(layer, state)
        return n

    # ------------------------------------------------------------------ deployment
    def deployment_vex(self, dep: dict, artifact_vex: list[tuple[dict, dict]] | None = None) -> dict:
        bom = _vex_bom(dep, "deployment")
        pol_protected = set(cdx.get_props(dep["metadata"]["component"], "o5g:protected-zone"))
        services: dict[str, list[dict]] = defaultdict(list)
        for s in cdx.iter_services(dep):
            nf = cdx.get_prop(s, "o5g:nf")
            if nf:
                services[nf].append(s)
        version = next((s.get("version") for ss in services.values() for s in ss if s.get("version")), self.src.version)
        n = 0
        for v in self.open5gs_vulns():
            sc = self.src.scope_of(v)
            vv = verdict(v, O5G_CPE, version)
            if vv.affected is False:
                continue
            deployed = {nf: services[nf] for nf in sc.nfs if nf in services}
            base = f"Open5GS {version}; {vv.basis}" + (f" ({vv.vers_range})" if vv.vers_range else "") + "."
            if not deployed:
                if not sc.precise:
                    continue
                n += 1
                bom["vulnerabilities"].append(_vuln_entry(
                    v, n, "not_affected", base + f" Affected NFs ({', '.join(sorted(sc.nfs))}) are not deployed.",
                    [{"ref": cdx.link_to(dep, "o5g:deployment")}], justification="requires_configuration"))
                self._count("deployment", "not_affected")
                continue
            groups: dict[tuple, dict] = {}
            for nf, svcs in sorted(deployed.items()):
                for s in svcs:
                    eps = _endpoints(s)
                    relevant = [e for e in eps if not sc.ifaces or endpoint_relevant(e["iface"], e["url"], sc.ifaces)]
                    kw: dict = {}
                    if sc.ifaces and not relevant and sc.ifaces - {"metrics", "http"}:
                        state, kw = "not_affected", {"justification": "requires_configuration"}
                        detail = (f"{s['name']}: vulnerable interface(s) {', '.join(sorted(sc.ifaces))} "
                                  f"not configured on this instance.")
                    else:
                        relevant = relevant or eps
                        zones = sorted({e["zone"] for e in relevant})
                        expo = ", ".join(f"{e['iface']} {e['url']} [{e['zone']}{', authenticated' if e['auth'] else ''}]" for e in relevant)
                        if relevant and all(z in pol_protected for z in zones):
                            state, kw = "not_affected", {"justification": "protected_at_perimeter"}
                            detail = f"{s['name']}: reachable only from protected zone(s) {', '.join(zones)} ({expo})."
                        elif vv.affected is True:
                            state = "exploitable"
                            kw = {"response": ["update"] if vv.fixed else None, "recommendation": _recommend(vv, "Open5GS")}
                            detail = f"{s['name']} exposes {expo}."
                        else:
                            state = "in_triage"
                            detail = f"{s['name']} exposes {expo}."
                    g = groups.setdefault((state, kw.get("justification")), {"kw": kw, "details": [], "refs": []})
                    g["details"].append(detail)
                    g["refs"].append(s["bom-ref"])
            for (state, _), g in sorted(groups.items()):
                n += 1
                bom["vulnerabilities"].append(_vuln_entry(
                    v, n, state, base + " " + " ".join(g["details"]),
                    [{"ref": cdx.link_to(dep, r)} for r in g["refs"]], **g["kw"]))
                self._count("deployment", state)
        # third-party findings carried over from the artifact VEX of the artifacts the services
        # are linked to (implemented-by), narrowed to the NFs that are deployed
        linked = set()
        for ss in services.values():
            for s in ss:
                for er in s.get("externalReferences", []) or []:
                    if er.get("type") == "bom" and er.get("url", "").startswith("urn:cdx:"):
                        linked.add(cdx.parse_bom_link(er["url"])[0])
        seen_tp: set[tuple] = set()
        for art, avex in artifact_vex or []:
            if linked and art["serialNumber"] not in linked:
                continue
            used_by = {}
            for c in cdx.iter_components(art):
                used_by[cdx.link_to(art, c["bom-ref"])] = set(cdx.get_props(c, "o5g:used-by-nf"))
            for e in avex.get("vulnerabilities", []):
                links = [a["ref"] for a in e.get("affects", [])]
                nfs = set().union(*(used_by.get(l, set()) for l in links)) if links else set()
                if not nfs or any(l in used_by and cdx.get_prop(cdx.find_ref(art, cdx.parse_bom_link(l)[2]) or {}, "o5g:nf")
                                  for l in links):
                    continue  # Open5GS findings are handled above
                live = [s for nf in sorted(nfs) for s in services.get(nf, [])]
                key = (e["id"], e["analysis"]["state"], bool(live))
                if key in seen_tp:
                    continue
                seen_tp.add(key)
                n += 1
                if not live:
                    ent = {**e, "bom-ref": f"vex:{e['id']}:{n}",
                           "analysis": {**e["analysis"], "state": "not_affected", "justification": "requires_configuration",
                                        "detail": e["analysis"].get("detail", "") +
                                        f" No deployed NF uses the affected library ({', '.join(sorted(nfs))})."},
                           "affects": [{"ref": cdx.link_to(dep, "o5g:deployment")}]}
                    ent["analysis"].pop("response", None)
                    ent.pop("recommendation", None)
                else:
                    ent = {**e, "bom-ref": f"vex:{e['id']}:{n}",
                           "affects": [{"ref": cdx.link_to(dep, s["bom-ref"])} for s in live]}
                bom["vulnerabilities"].append(ent)
                self._count("deployment", ent["analysis"]["state"])
        return cdx.finalize(bom)


def _endpoints(service: dict) -> list[dict]:
    out = []
    for p in service.get("properties", []) or []:
        if p["name"].startswith("o5g:endpoint:"):
            iface = p["name"].split(":", 2)[2]
            url, *rest = p["value"].split()
            kv = dict(x.split("=", 1) for x in rest if "=" in x)
            out.append({"iface": iface, "url": url, "zone": kv.get("zone", ""), "auth": kv.get("auth") == "true"})
    return out
