"""Source SBOM (product level) and WebUI SBOM generation."""
from __future__ import annotations

import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path

from . import cdx, cpemap, meson
from .nf import NFS, nf_of_binary

PLATFORM_LIBC = {"threads", "rt", "dl", "m", "pthread"}
PLATFORM_OTHER = {"posix4", "socket", "nsl", "execinfo"}   # non-Linux helpers; recorded as a property only

KNOWN_UPSTREAMS = {   # wrap repo name -> upstream it was forked from
    "freeDiameter": "https://github.com/freeDiameter/freeDiameter",
    "libtins": "https://github.com/mfontanini/libtins",
    "prometheus-client-c": "https://github.com/digitalocean/prometheus-client-c",
}

# holder / header evidence -> (origin name, purl or None, cpe key or None)
VENDOR_ORIGINS: list[tuple[re.Pattern, str, str | None, str | None]] = [
    (re.compile(r"Lev Walkin"), "asn1c runtime skeletons", "pkg:github/vlm/asn1c", None),
    (re.compile(r"Dave Gamble|cJSON"), "cJSON", "pkg:github/DaveGamble/cJSON", "cjson"),
    (re.compile(r"OpenSSL Project"), "OpenSSL (derived code)", "pkg:github/openssl/openssl", None),
    (re.compile(r"j@w1\.fi|Jouni Malinen"), "hostap / wpa_supplicant (derived code)", "pkg:generic/hostap", None),
    (re.compile(r"GmSSL"), "GmSSL (derived code)", "pkg:github/guanzhi/GmSSL", None),
    (re.compile(r"Google Inc"), "curve25519-donna", "pkg:github/agl/curve25519-donna", None),
    (re.compile(r"Luigi Rizzo|Universita. di Pisa|FreeBSD|NetBSD Foundation|Yandex"), "FreeBSD ipfw / dummynet (userspace port)",
     "pkg:generic/ipfw", None),
    (re.compile(r"Apache Software Foundation|Licensed to the Apache"), "Apache Portable Runtime (derived code)",
     "pkg:github/apache/apr", None),
    (re.compile(r"Thomas Klausner|Alexandre Westfahl|WIDE Project|Teraoka Laboratory"), "freeDiameter (derived code)",
     "pkg:github/freeDiameter/freeDiameter", None),
    (re.compile(r"Niels Provos|Nick Mathewson"), "libevent (derived code)", "pkg:github/libevent/libevent", None),
]

FIRST_PARTY = re.compile(r"Affero|Sukchan Lee|This file is part of Open5GS|NextEPC|Open5gs Group", re.I)



def _license_of(header: str) -> dict | None:
    if re.search(r"Apache License|Licensed to the Apache", header):
        return {"license": {"id": "Apache-2.0"}}
    if "Permission is hereby granted, free of charge" in header:
        return {"license": {"id": "MIT"}}
    if re.search(r"public domain", header, re.I):
        return {"license": {"name": "Public domain"}}
    if re.search(r"Redistribution and use in source and binary forms|BSD license", header, re.I):
        return {"license": {"name": "BSD-style (see file header)"}}
    return None


def leading_comments(text: str) -> str:
    """Return the consecutive comment blocks at the top of a C file (the licence headers)."""
    out, i, n = [], 0, len(text)
    while i < n:
        while i < n and text[i] in " \t\r\n":
            i += 1
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(text[i:j])
            i = j
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(text[i:j])
            i = j
        else:
            break
    return "\n".join(out)


def _holder(header: str) -> str | None:
    for line in header.splitlines():
        if FIRST_PARTY.search(line):
            continue
        m = re.search(r"Copyright\s*(?:\(c\)|\(C\)|©)?\s*(.*)", line)
        if m:
            h = m.group(1)
            h = re.sub(r"<[^>]*>", "", h)
            h = re.sub(r"\b(19|20)\d\d\b[\d ,\-]*", "", h)
            h = re.sub(r"(?i)all rights reserved\.?|^by\s+", "", h)
            h = re.sub(r"[\s*]+", " ", h).strip(" .,*-")
            if h and "ownership" not in h:
                return h
    if "Licensed to the Apache" in header:
        return "Apache Software Foundation"
    return None


# ----------------------------------------------------------------------------- helpers
def git_info(root: Path) -> dict:
    def run(*args):
        try:
            return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
                                  timeout=20).stdout.strip() or None
        except (OSError, subprocess.SubprocessError):
            return None
    if not (root / ".git").exists():
        return {}
    return {"commit": run("rev-parse", "HEAD"), "describe": run("describe", "--tags", "--always", "--dirty"),
            "remote": run("config", "--get", "remote.origin.url")}


def _github_purl(url: str, rev: str | None) -> str | None:
    m = re.match(r"(?:https?://|git@)github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?/?$", url or "")
    if not m:
        return None
    return f"pkg:github/{m.group(1)}/{m.group(2)}" + (f"@{rev}" if rev else "")


def _cjson_version(root: Path) -> str | None:
    h = root / "lib/third-party/cjson/cJSON.h"
    if not h.exists():
        return None
    t = h.read_text(errors="replace")
    parts = [re.search(rf"#define CJSON_VERSION_{x}\s+(\d+)", t) for x in ("MAJOR", "MINOR", "PATCH")]
    return ".".join(p.group(1) for p in parts) if all(parts) else None


def scan_vendored(root: Path, lib_dirs: list[str]) -> dict[str, list[dict]]:
    """Group non-AGPL third-party / generated files under lib/ by owning library dir."""
    groups: dict[tuple[str, str], dict] = {}
    gen_groups: dict[tuple[str, str], dict] = {}
    lib_dirs_sorted = sorted(lib_dirs, key=len, reverse=True)

    def owner(rel_dir: str) -> str | None:
        for d in lib_dirs_sorted:
            if rel_dir == d or rel_dir.startswith(d + "/"):
                return d
        return None

    for f in sorted((root / "lib").rglob("*")):
        if f.suffix not in (".c", ".h") or not f.is_file():
            continue
        rel = str(f.relative_to(root))
        if "/support/" in rel or "/templates/" in rel:
            continue
        try:
            with f.open(errors="replace") as fh:
                header = leading_comments(fh.read(16384))
        except OSError:
            continue
        rel_dir = str(f.parent.relative_to(root))
        own = owner(rel_dir)
        if not own:
            continue
        g = re.search(r"Generated by (asn1c\S*)(?: \((\S+)\))?", header)
        if g:
            src = re.search(r'found in "([^"]+)"', header)
            key = (own, g.group(1))
            e = gen_groups.setdefault(key, {"dir": own, "generator": g.group(1), "generator_url": g.group(2),
                                            "sources": set(), "files": []})
            if src:
                e["sources"].add(Path(src.group(1)).name)
            e["files"].append(rel)
            continue
        origin = next(((n, p, c) for rx, n, p, c in VENDOR_ORIGINS if rx.search(header)), None)
        first_party = bool(FIRST_PARTY.search(header))
        if first_party and not origin:   # Open5GS licence / authorship only: first-party code
            continue
        holder = _holder(header) or (origin[0] if origin else None)
        if not holder:
            continue
        name, purl, cpe_key = origin if origin else (f"third-party code ({holder})", None, None)
        key = (own, name)
        e = groups.setdefault(key, {"dir": own, "name": name, "purl": purl, "cpe_key": cpe_key,
                                    "holders": set(), "licenses": [], "files": [], "modified": 0})
        e["modified"] += int(first_party)
        e["holders"].add(holder)
        lic = _license_of(header)
        if lic and lic not in e["licenses"]:
            e["licenses"].append(lic)
        e["files"].append(rel)

    out: dict[str, list[dict]] = defaultdict(list)
    for (own, _), e in sorted(groups.items()):
        out[own].append({"kind": "vendored", **e})
    for (own, _), e in sorted(gen_groups.items()):
        out[own].append({"kind": "generated", **e})
    return out


def _reduce(direct: dict[str, set[str]]) -> dict[str, set[str]]:
    """Transitive reduction over the internal-target graph."""
    memo: dict[str, set[str]] = {}

    def closure(n: str, stack=()) -> set[str]:
        if n in memo:
            return memo[n]
        if n in stack:
            return set()
        out = set()
        for d in direct.get(n, ()):
            out.add(d)
            out |= closure(d, stack + (n,))
        memo[n] = out
        return out

    reduced = {}
    for n, ds in direct.items():
        indirect = set()
        for d in ds:
            indirect |= closure(d)
        reduced[n] = {d for d in ds if d not in indirect}
    return reduced


# ----------------------------------------------------------------------------- source SBOM
def build_source_sbom(root: str | Path, *, cpe_map: dict | None = None, webui_link: str | None = None) -> dict:
    root = Path(root).resolve()
    cpe_map = cpe_map or cpemap.load_map(None)
    proj = meson.parse_project(root)
    version = proj.version or "0.0.0"
    git = git_info(root)
    tag = f"v{version}"
    base_purl = f"pkg:github/open5gs/open5gs@{tag}"

    product = {
        "type": "application", "bom-ref": "o5g:product", "supplier": {"name": "Open5GS"},
        "name": "open5gs", "version": version,
        "description": "Open5GS 5G Core and EPC (source release)",
        "licenses": [{"expression": proj.license}] if proj.license else [],
        "purl": base_purl,
        "cpe": cpemap.cpe23("open5gs:open5gs", version),
        "externalReferences": [
            {"type": "vcs", "url": "https://github.com/open5gs/open5gs"},
            {"type": "website", "url": "https://open5gs.org"},
            {"type": "issue-tracker", "url": "https://github.com/open5gs/open5gs/issues"},
            {"type": "advisories", "url": "https://github.com/open5gs/open5gs/security/advisories"},
        ],
        "properties": cdx.props(git_commit=git.get("commit"), git_describe=git.get("describe"),
                                meson_files=len(proj.files)),
    }
    if not product["licenses"]:
        product.pop("licenses")
    bom = cdx.new_bom(product, lifecycle="pre-build",
                      properties=cdx.props(layer="source", parse_errors=len(proj.errors)))
    comps: dict[str, dict] = {}
    direct: dict[str, set[str]] = defaultdict(set)
    ext_edges: dict[str, set[str]] = defaultdict(set)

    # --- classify targets
    exe_keys = [k for k, t in proj.targets.items() if t.func == "executable" and nf_of_binary(t.name)
                and t.dir.startswith("src/")]
    lib_keys = [k for k, t in proj.targets.items() if t.dir.startswith("lib/") and t.func != "executable"]
    fold: dict[str, str] = {}   # static libs under src/<nf> -> executable key
    for k, t in proj.targets.items():
        if t.dir.startswith("src/") and t.func != "executable":
            top = "/".join(t.dir.split("/")[:2])
            exe = next((e for e in exe_keys if proj.targets[e].dir == top), None)
            if exe:
                fold[k] = exe

    def ref_of(key: str) -> str:
        if key in fold:
            key = fold[key]
        t = proj.targets[key]
        if t.func == "executable":
            return f"o5g:nf:{nf_of_binary(t.name)}"
        return f"o5g:lib:{t.name}"

    subproj_refs: dict[str, str] = {}
    wraps = meson.parse_wraps(root)
    for w in wraps:
        name = w.get("directory") or w["name"]
        ref = cdx.safe_ref("o5g:subproject", name)
        subproj_refs[w["name"]] = ref
        subproj_refs[name] = ref
        url, rev = w.get("url"), w.get("revision")
        c = {"type": "library", "bom-ref": ref, "name": name, "version": rev or "unknown", "scope": "required",
             "description": f"meson subproject ({w.get('wrap_type', 'wrap')})",
             "properties": cdx.props(wrap_file=w["file"], wrap_type=w.get("wrap_type"),
                                     cpe_product=cpemap.lookup(cpe_map, name))}
        purl = _github_purl(url, rev) if url else None
        if purl:
            c["purl"] = purl
        if url:
            c["externalReferences"] = [{"type": "vcs", "url": url}]
        up = KNOWN_UPSTREAMS.get(name)
        if up and url and up.rstrip("/").lower() not in url.lower():
            c["pedigree"] = {"ancestors": [{"type": "library", "name": name, "purl": _github_purl(up, None),
                                            "externalReferences": [{"type": "vcs", "url": up}]}],
                             "notes": f"Open5GS-maintained fork of {up}"}
        comps[ref] = c

    for k in exe_keys:
        t = proj.targets[k]
        nf = nf_of_binary(t.name)
        info = NFS[nf]
        dirs = sorted({t.dir} | {proj.targets[s].dir for s, e in fold.items() if e == k})
        comps[ref_of(k)] = {
            "type": "application", "bom-ref": ref_of(k), "name": t.name, "version": version,
            "description": f"Open5GS {nf.upper()} - {info['name']}",
            "purl": f"{base_purl}#{t.dir}",
            "properties": cdx.props(nf=nf, binary=t.name, source_dir=dirs, interface=info["ifaces"],
                                    generation=info["gen"], meson_target=k),
        }
    for k in lib_keys:
        t = proj.targets[k]
        comps[ref_of(k)] = {
            "type": "library", "bom-ref": ref_of(k), "name": f"lib{t.name}", "version": version,
            "description": f"Open5GS internal library ({t.dir})",
            "purl": f"{base_purl}#{t.dir}",
            "properties": cdx.props(source_dir=t.dir, installed=t.install, meson_target=k,
                                    conditional=True if t.conditional else None),
        }

    platform_other: set[str] = set()

    def ext_ref(e: meson.External) -> str | None:
        if e.kind == "subproject":
            return subproj_refs.get(e.name)
        if e.name in PLATFORM_OTHER:
            platform_other.add(e.name)
            return None
        if e.name in PLATFORM_LIBC or (e.kind == "library" and e.name in ("c",)):
            ref = "ext:system:libc"
            comps.setdefault(ref, {"type": "library", "bom-ref": ref, "name": "libc", "scope": "required",
                                   "description": "C runtime (threads, rt, dl, m)",
                                   "properties": cdx.props(dependency_kind="system",
                                                           cpe_product=cpemap.lookup(cpe_map, "glibc"))})
            return ref
        ref = cdx.safe_ref("ext", e.kind, e.name)
        c = comps.get(ref)
        if c is None:
            c = {"type": "library", "bom-ref": ref, "name": e.name,
                 "scope": "required" if e.required else "optional",
                 "description": "external build dependency (version resolved at build time)",
                 "properties": cdx.props(dependency_kind=e.kind, version_constraint=e.constraint,
                                         fallback_subproject=e.fallback,
                                         cpe_product=cpemap.lookup(cpe_map, e.name))}
            comps[ref] = c
        elif e.required and c.get("scope") == "optional":
            c["scope"] = "required"
        return ref

    for k in exe_keys + lib_keys + list(fold):
        src_ref = ref_of(k)
        internal, external = proj.target_deps(k)
        for i in internal:
            if i in proj.targets and (proj.targets[i].dir.startswith("lib/") or i in fold):
                r = ref_of(i)
                if r != src_ref:
                    direct[src_ref].add(r)
        for e in external:
            r = ext_ref(e)
            if r:
                ext_edges[src_ref].add(r)
                if e.fallback and e.fallback in subproj_refs:
                    ext_edges[r].add(subproj_refs[e.fallback])

    reduced = _reduce(direct)
    # external deps: drop those already provided through an internal dependency
    full_ext: dict[str, set[str]] = {}

    def ext_closure(n, stack=()):
        if n in full_ext:
            return full_ext[n]
        out = set(ext_edges.get(n, ()))
        for d in direct.get(n, ()):
            if d not in stack:
                out |= ext_closure(d, stack + (n,))
        full_ext[n] = out
        return out

    for n in set(direct) | set(ext_edges):
        inherited = set()
        for d in direct.get(n, ()):
            inherited |= ext_closure(d)
        mine = {e for e in ext_edges.get(n, ()) if e not in inherited}
        cdx.add_dependency(bom, n, reduced.get(n, set()) | mine)

    # --- vendored / generated code nested in owning library
    lib_dirs = {proj.targets[k].dir: ref_of(k) for k in lib_keys}
    vend = scan_vendored(root, list(lib_dirs))
    cjv = _cjson_version(root)
    for d, items in vend.items():
        parent = comps[lib_dirs[d]]
        for it in items:
            if it["kind"] == "vendored":
                ref = cdx.safe_ref("o5g:vendored", d, it["name"])
                c = {"type": "library", "bom-ref": ref, "name": it["name"], "scope": "required",
                     "copyright": "; ".join(sorted(it["holders"]))[:1000],
                     "pedigree": {"notes": f"Vendored into {d} ({len(it['files'])} files, {it['modified']} carrying "
                                           f"Open5GS modifications); detected from third-party copyright headers."},
                     "properties": cdx.props(code_origin="vendored", vendored_file=it["files"][:200],
                                             cpe_product=cpemap.lookup(cpe_map, it["cpe_key"]) if it["cpe_key"] else None)}
                if it["name"] == "cJSON" and cjv:
                    c["version"] = cjv
                    c["cpe"] = cpemap.cpe23("cjson_project:cjson", cjv)
                    c["purl"] = f"{it['purl']}@v{cjv}"
                elif it["purl"]:
                    c["purl"] = it["purl"]
                if it["licenses"]:
                    c["licenses"] = it["licenses"][:1] if len(it["licenses"]) == 1 else \
                        [l for l in it["licenses"] if "id" in l.get("license", {})][:1] or it["licenses"][:1]
            else:
                ref = cdx.safe_ref("o5g:generated", d, it["generator"])
                c = {"type": "library", "bom-ref": ref, "name": f"generated code ({it['generator']})", "scope": "required",
                     "description": f"Code generated into {d} from {', '.join(sorted(it['sources'])) or 'ASN.1'}",
                     "properties": cdx.props(code_origin="generated", generator=it["generator"],
                                             generator_url=it["generator_url"], generated_from=sorted(it["sources"]),
                                             generated_file_count=len(it["files"]))}
            parent.setdefault("components", []).append(c)
            cdx.add_dependency(bom, parent["bom-ref"], [ref])

    if webui_link:
        comps["o5g:webui"] = {"type": "application", "bom-ref": "o5g:webui", "name": "open5gs-webui",
                              "version": version, "description": "Open5GS WebUI (Node.js); inventory in linked BOM",
                              "purl": f"{base_purl}#webui",
                              "externalReferences": [{"type": "bom", "url": webui_link,
                                                      "comment": "WebUI npm SBOM (BOM-Link)"}]}
        product["externalReferences"].append({"type": "bom", "url": webui_link.split("#")[0],
                                              "comment": "WebUI SBOM"})

    bom["components"] = sorted(comps.values(), key=lambda c: (c["type"] != "application", c["bom-ref"]))
    cdx.add_dependency(bom, "o5g:product", [r for r in comps if r.startswith("o5g:nf:")] +
                       (["o5g:webui"] if webui_link else []))
    if platform_other:
        bom["metadata"]["properties"] += cdx.props(platform_specific_library=sorted(platform_other))
    if proj.errors:
        bom["metadata"]["properties"] += cdx.props(parse_error=proj.errors[:50])
    return cdx.finalize(bom)


# ----------------------------------------------------------------------------- WebUI SBOM
def build_webui_sbom(root: str | Path, *, version: str | None = None, include_dev: bool = False) -> dict | None:
    root = Path(root)
    lock = root / "webui" / "package-lock.json"
    pkg = root / "webui" / "package.json"
    if not lock.exists() and not pkg.exists():
        return None
    meta = json.loads(pkg.read_text()) if pkg.exists() else {}
    app = {"type": "application", "bom-ref": "o5g:webui", "name": meta.get("name", "open5gs-webui"),
           "version": version or meta.get("version", "0.0.0"), "description": "Open5GS WebUI",
           "purl": f"pkg:github/open5gs/open5gs@v{version}#webui" if version else None}
    if not app["purl"]:
        app.pop("purl")
    bom = cdx.new_bom(app, lifecycle="pre-build", properties=cdx.props(layer="webui"))
    if not lock.exists():
        return cdx.finalize(bom)
    data = json.loads(lock.read_text())
    comps: dict[str, dict] = {}
    if "packages" in data:   # lockfile v2/v3
        pk = data["packages"]

        def resolve(from_path: str, dep: str) -> str | None:
            base = from_path
            while True:
                cand = f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}"
                if cand in pk:
                    return cand
                if not base:
                    return None
                idx = base.rfind("/node_modules/")
                base = base[:idx] if idx >= 0 else ""

        refs = {}
        for path, info in pk.items():
            if not path or info.get("link"):
                continue
            if info.get("dev") and not include_dev:
                continue
            name = info.get("name") or path.split("node_modules/")[-1]
            ver = info.get("version", "")
            purl = _npm_purl(name, ver)
            ref = cdx.safe_ref("npm", path)
            refs[path] = ref
            c = {"type": "library", "bom-ref": ref, "name": name, "version": ver, "purl": purl,
                 "scope": "optional" if info.get("optional") else "required"}
            if info.get("license"):
                c["licenses"] = [{"expression": info["license"]}] if " " in info["license"] else \
                    [{"license": {"name": info["license"]}}]
            if info.get("integrity", "").startswith("sha512-"):
                import base64
                c["hashes"] = [{"alg": "SHA-512", "content": base64.b64decode(info["integrity"][7:]).hex()}]
            if info.get("resolved"):
                c["externalReferences"] = [{"type": "distribution", "url": info["resolved"]}]
            comps[ref] = c
        root_info = pk.get("", {})
        top = []
        for dep in list(root_info.get("dependencies", {})) + (list(root_info.get("devDependencies", {})) if include_dev else []):
            r = resolve("", dep)
            if r in refs:
                top.append(refs[r])
        cdx.add_dependency(bom, "o5g:webui", top)
        for path, info in pk.items():
            if path not in refs:
                continue
            ds = []
            for dep in list(info.get("dependencies", {})) + list(info.get("optionalDependencies", {})):
                r = resolve(path, dep)
                if r in refs:
                    ds.append(refs[r])
            cdx.add_dependency(bom, refs[path], ds)
    else:                     # lockfile v1
        def walk(deps: dict, parent: str, prefix: str):
            ds = []
            for name, info in deps.items():
                if info.get("dev") and not include_dev:
                    continue
                path = f"{prefix}node_modules/{name}"
                ref = cdx.safe_ref("npm", path)
                comps[ref] = {"type": "library", "bom-ref": ref, "name": name, "version": info.get("version", ""),
                              "purl": _npm_purl(name, info.get("version", "")), "scope": "required"}
                ds.append(ref)
                walk(info.get("dependencies", {}), ref, path + "/")
            cdx.add_dependency(bom, parent, ds)
        walk(data.get("dependencies", {}), "o5g:webui", "")
    bom["components"] = sorted(comps.values(), key=lambda c: c["bom-ref"])
    for c in bom["components"]:
        cpes = cpemap.DEFAULT_MAP.get(c["name"].lower())
        if cpes:
            c["cpe"] = cpemap.cpe23(cpes[0], c["version"])
    return cdx.finalize(bom)


def _npm_purl(name: str, version: str) -> str:
    from urllib.parse import quote
    if name.startswith("@"):
        scope, n = name[1:].split("/", 1)
        return f"pkg:npm/%40{quote(scope)}/{quote(n)}@{quote(version)}"
    return f"pkg:npm/{quote(name)}@{quote(version)}"
