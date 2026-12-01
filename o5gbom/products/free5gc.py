"""free5GC (v3.x / v4.x) profile.

free5GC is a Go multi-repo: the umbrella repo pins every NF (git submodules under NFs/ and webconsole)
and each NF is its own Go module with its own version tag; shared first-party modules
(openapi, nas, ngap, pfcp, util, aper, sctp, go-gtp5gnl, ...) are pinned *per NF* and can differ.
The UPF needs the gtp5g Linux kernel module.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import yaml

from .. import cdx, cpemap, elf, gobin, gomod, jslock
from ..artifact import artifact_metadata, make_package_component
from ..deployment import Endpoint, Instance, Peer, _as_list
from ..rootfs import ImageMeta, RootFS
from ..versions import describe_to_semver, parse_semver
from .base import Profile

ORG = "github.com/free5gc/"

NFS: dict[str, dict] = {
    "amf":   {"name": "Access and Mobility Management Function", "ifaces": ["sbi", "ngap"]},
    "smf":   {"name": "Session Management Function", "ifaces": ["sbi", "pfcp"]},
    "upf":   {"name": "User Plane Function (go-upf + gtp5g)", "ifaces": ["pfcp", "gtpu"], "module": ORG + "go-upf"},
    "ausf":  {"name": "Authentication Server Function", "ifaces": ["sbi"]},
    "udm":   {"name": "Unified Data Management", "ifaces": ["sbi"]},
    "udr":   {"name": "Unified Data Repository", "ifaces": ["sbi", "db"]},
    "pcf":   {"name": "Policy Control Function", "ifaces": ["sbi", "db"]},
    "nssf":  {"name": "Network Slice Selection Function", "ifaces": ["sbi"]},
    "nrf":   {"name": "NF Repository Function (incl. OAuth2 token issuer)", "ifaces": ["sbi", "db"]},
    "bsf":   {"name": "Binding Support Function", "ifaces": ["sbi"]},
    "chf":   {"name": "Charging Function", "ifaces": ["sbi", "db", "diameter", "ftp"]},
    "nef":   {"name": "Network Exposure Function", "ifaces": ["sbi"]},
    "n3iwf": {"name": "Non-3GPP Interworking Function", "ifaces": ["ike", "nwu", "gtpu"]},
    "tngf":  {"name": "Trusted Non-3GPP Gateway Function", "ifaces": ["ike", "nwu", "radius", "gtpu"]},
    "webconsole": {"name": "WebConsole (subscriber provisioning)", "ifaces": ["webui", "db", "ftp"]},
}
for _k, _v in NFS.items():
    _v.setdefault("module", ORG + _k)
MODULE_TO_NF = {v["module"]: k for k, v in NFS.items()}


def _git(cwd: Path, *args, timeout=30) -> str | None:
    try:
        r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else None
    except (OSError, subprocess.SubprocessError):
        return None


def _gitmodules(root: Path) -> dict[str, str]:
    f = root / ".gitmodules"
    out, cur = {}, None
    if f.is_file():
        for line in f.read_text().splitlines():
            m = re.match(r"\s*path\s*=\s*(\S+)", line)
            if m:
                cur = m.group(1)
            m = re.match(r"\s*url\s*=\s*(\S+)", line)
            if m and cur:
                out[cur] = m.group(1)
    return out


class Free5GC(Profile):
    key = "free5gc"
    display = "free5GC"
    versioning = "module"
    nfs = NFS
    default_sbi_port = 8000

    def detect(self, src: Path) -> bool:
        return any((src / "NFs").glob("*/go.mod")) and "free5gc" in ((src / ".gitmodules").read_text()
                                                                    if (src / ".gitmodules").exists() else
                                                                    (src / "README.md").read_text(errors="replace")
                                                                    if (src / "README.md").exists() else "").lower()

    def binary_of(self, nf: str) -> str:
        return nf

    # ------------------------------------------------------------------ source
    def _nf_dirs(self, root: Path) -> dict[str, Path]:
        out = {}
        for d in sorted((root / "NFs").glob("*/go.mod")):
            nf = d.parent.name.replace("go-", "")
            out[nf] = d.parent
        if (root / "webconsole" / "go.mod").is_file():
            out["webconsole"] = root / "webconsole"
        return out

    def _nf_version(self, root: Path, rel: str, d: Path, url: str | None, resolve_tags: bool,
                    tag_cache: dict) -> tuple[str, str, str | None]:
        """Return (version, basis, commit)."""
        commit = None
        ls = _git(root, "ls-tree", "HEAD", rel)
        if ls and " commit " in ls:
            commit = ls.split()[2]
        commit = commit or _git(d, "rev-parse", "HEAD")
        exact = _git(d, "describe", "--tags", "--exact-match")
        if exact:
            return exact, "git tag (exact)", commit
        if resolve_tags and url and commit:
            if url not in tag_cache:
                refs = _git(root, "ls-remote", "--tags", url, timeout=60) or ""
                tag_cache[url] = {}
                for line in refs.splitlines():
                    sha, ref = line.split("\t")
                    tag = ref.removeprefix("refs/tags/").removesuffix("^{}")
                    tag_cache[url].setdefault(sha, tag)
            if commit in tag_cache[url]:
                return tag_cache[url][commit], "git ls-remote tag", commit
        desc = _git(d, "describe", "--tags")
        if desc:
            base, after = describe_to_semver(desc)
            ts = _git(d, "log", "-1", "--format=%cd", "--date=format-local:%Y%m%d%H%M%S")
            if base and after and ts and commit:
                maj, mi, pa, _ = parse_semver(base)
                return f"v{maj}.{mi}.{pa + 1}-0.{ts}-{commit[:12]}", f"pseudo-version after {desc}", commit
            if base:
                return "v" + base, "git describe", commit
        if commit:
            return f"v0.0.0-{commit[:12]}", "commit only (no tag found; use --resolve-tags)", commit
        return "unknown", "no git metadata", None

    def build_source(self, src, *, cpe_map, assign, opts) -> dict[str, dict]:
        root = Path(src).resolve()
        resolve_tags = bool(opts.get("resolve_tags"))
        umb_desc = opts.get("product_version") or _git(root, "describe", "--tags")
        umb, after = describe_to_semver(umb_desc)
        umb = umb or (umb_desc or "unknown").lstrip("v")
        out: dict[str, dict] = {}

        webui = None
        fe = root / "webconsole" / "frontend"
        if not opts.get("no_webui") and fe.is_dir():
            webui = jslock.build_js_sbom(fe, app_ref="o5g:webui", app_name="free5gc-webconsole-frontend",
                                         version=umb, include_dev=opts.get("webui_dev", False),
                                         purl=f"pkg:github/free5gc/webconsole@v{umb}#frontend" if umb != "unknown" else None)
            if webui:
                webui["metadata"]["properties"] += cdx.props(product=self.key)
                assign("webui", webui)
                out["webui"] = webui

        lic = (root / "LICENSE").read_text(errors="replace") if (root / "LICENSE").exists() else ""
        product = {
            "type": "application", "bom-ref": "o5g:product", "supplier": {"name": "free5GC"}, "name": "free5gc",
            "version": umb, "description": "free5GC 5G core (umbrella release)",
            "purl": f"pkg:github/free5gc/free5gc@v{umb}" if umb != "unknown" else None,
            "cpe": cpemap.cpe23("free5gc:free5gc", umb) if umb != "unknown" else None,
            "externalReferences": [{"type": "vcs", "url": "https://github.com/free5gc/free5gc"},
                                   {"type": "website", "url": "https://free5gc.org"},
                                   {"type": "advisories", "url": "https://github.com/free5gc/free5gc/security/advisories"}],
            "properties": cdx.props(product=self.key, git_describe=umb_desc, after_tag=after or None,
                                    git_commit=_git(root, "rev-parse", "HEAD"), cpe_product="free5gc:free5gc",
                                    go_module="github.com/free5gc/free5gc"),
        }
        if "Apache License" in lic:
            product["licenses"] = [{"license": {"id": "Apache-2.0"}}]
        for k in ("purl", "cpe"):
            if not product[k]:
                product.pop(k)
        bom = cdx.new_bom(product, lifecycle="pre-build",
                          properties=cdx.props(layer="source", product=self.key))
        comps: dict[str, dict] = {}
        mods: dict[tuple[str, str], dict] = {}
        urls = _gitmodules(root)
        tag_cache: dict = {}

        for nf, d in self._nf_dirs(root).items():
            gm = gomod.load(d)
            if not gm:
                continue
            rel = str(d.relative_to(root))
            ver, basis, commit = self._nf_version(root, rel, d, urls.get(rel), resolve_tags, tag_cache)
            ref = f"o5g:nf:{nf}"
            info = NFS.get(nf, {"name": nf, "ifaces": []})
            sv = ver.lstrip("v")
            prods = [f"free5gc:{nf}"] + (["free5gc:go-upf"] if nf == "upf" else [])
            c = {"type": "application", "bom-ref": ref, "name": nf, "version": ver,
                 "description": f"free5GC {nf.upper()} - {info['name']}",
                 "purl": gomod.golang_purl(gm.module, ver if ver != "unknown" else None),
                 "externalReferences": [{"type": "vcs", "url": urls.get(rel, f"https://{gm.module}")}],
                 "properties": cdx.props(nf=nf, binary=nf, go_module=gm.module, go_directive=gm.go,
                                         go_toolchain=gm.toolchain or None, source_dir=rel, git_commit=commit,
                                         version_basis=basis, interface=info["ifaces"], cpe_product=prods)}
            if parse_semver(sv):
                c["cpe"] = cpemap.cpe23(prods[0], sv)
            comps[ref] = c
            deps = []
            for r in gm.requires:
                path, v, replaced = gm.effective(r)
                key = (path, v)
                m = mods.get(key)
                if m is None:
                    first = path.startswith(ORG)
                    m = {"type": "library", "bom-ref": cdx.safe_ref("go", f"{path}@{v}"), "name": path,
                         "version": v, "purl": gomod.golang_purl(path, v), "scope": "required",
                         "properties": cdx.props(go_module=path, first_party=first or None,
                                                 go_sum=gm.sums.get((r.path, r.version)),
                                                 cpe_product=[f"free5gc:{path.rsplit('/', 1)[-1]}"] if first else None)}
                    if first and parse_semver(v.lstrip("v")):
                        m["cpe"] = cpemap.cpe23(f"free5gc:{path.rsplit('/', 1)[-1]}", v.lstrip("v"))
                    if replaced:
                        m["properties"] += cdx.props(replaces=f"{r.path}@{r.version}")
                    mods[key] = m
                m["properties"] += cdx.props(**{("required_by_direct" if not r.indirect else "required_by_indirect"): nf})
                deps.append(m["bom-ref"])
            cdx.add_dependency(bom, ref, deps)
            if nf == "upf":
                g = {"type": "device-driver", "bom-ref": "o5g:ext:gtp5g", "name": "gtp5g", "scope": "required",
                     "description": "GTP-U Linux kernel module used by go-upf (forwarder: gtp5g); version is "
                                    "installed separately on the UPF host",
                     "purl": "pkg:github/free5gc/gtp5g",
                     "externalReferences": [{"type": "vcs", "url": "https://github.com/free5gc/gtp5g"}],
                     "properties": cdx.props(cpe_product="free5gc:gtp5g")}
                comps[g["bom-ref"]] = g
                cdx.add_dependency(bom, ref, [g["bom-ref"]])
        if webui and "o5g:nf:webconsole" in comps:
            comps["o5g:nf:webconsole"].setdefault("externalReferences", []).append(
                {"type": "bom", "url": cdx.link_to(webui, "o5g:webui"), "comment": "WebConsole frontend SBOM (BOM-Link)"})
            product["externalReferences"].append({"type": "bom", "url": cdx.link_to(webui), "comment": "WebConsole frontend SBOM"})
        bom["components"] = sorted(comps.values(), key=lambda c: c["bom-ref"]) + \
            sorted(mods.values(), key=lambda c: (c["name"], c["version"]))
        cdx.add_dependency(bom, "o5g:product", [r for r in comps if r.startswith("o5g:nf:")])
        bom = cdx.finalize(bom)
        assign("source", bom)
        out["source"] = bom
        return out

    # ------------------------------------------------------------------ artifact
    def build_artifact(self, rfs: RootFS, *, kind: str, name: str | None = None, source_bom: dict | None = None,
                       image: ImageMeta | None = None, cpe_map: dict | None = None, all_packages: bool = True,
                       resolve_with: RootFS | None = None) -> dict:
        cpe_map = cpe_map or cpemap.load_map(None)
        distro = rfs.os_release.get("ID", "")
        distro_ver = rfs.os_release.get("VERSION_ID", "")
        src_index: dict[str, dict] = {}
        if source_bom:
            for c in cdx.iter_components(source_bom):
                src_index[c.get("bom-ref", "")] = c
        src_mods = {(cdx.get_prop(c, "o5g:go-module"), c.get("version")): c["bom-ref"]
                    for c in src_index.values() if c.get("type") == "library" and cdx.get_prop(c, "o5g:go-module")}

        comps: dict[str, dict] = {}
        pkg_ref: dict[str, str] = {}
        if all_packages:
            for p in rfs.packages.values():
                c = make_package_component(rfs, p, distro, distro_ver, cpe_map)
                comps[c["bom-ref"]] = c
                pkg_ref[p.key] = c["bom-ref"]

        bins: list[tuple[str, Path, gobin.GoBuildInfo]] = []
        kmods: list[tuple[str, dict]] = []
        for ipath, hpath in rfs.walk_files():
            if os.path.islink(hpath):
                continue
            base = os.path.basename(ipath)
            if re.match(r"^gtp5g\.ko(\.(xz|zst|gz))?$", base):
                info = gobin.read_kmod_info(hpath)
                if info is not None:
                    kmods.append((ipath, info))
                continue
            try:
                st = hpath.stat()
            except OSError:
                continue
            if st.st_size < 256 * 1024 or not (st.st_mode & 0o111):
                continue
            bi = gobin.read_buildinfo(hpath)
            if bi and bi.main and (bi.main.path in MODULE_TO_NF or bi.path.startswith(ORG)):
                bins.append((ipath, hpath, bi))

        umbrella_versions = []
        deps_of: dict[str, set[str]] = {}
        mod_users: dict[str, set[str]] = {}
        for ipath, hpath, bi in bins:
            nf = MODULE_TO_NF.get(bi.main.path) or bi.main.path.rsplit("/", 1)[-1]
            ldx = bi.ldflags_x
            umb = ldx.get("github.com/free5gc/util/version.VERSION")
            commit = ldx.get("github.com/free5gc/util/version.COMMIT_HASH") or bi.settings.get("vcs.revision")
            if umb:
                umbrella_versions.append(umb)
            ver, basis = bi.main.version, "Go build info (main module version)"
            sref = f"o5g:nf:{nf}"
            sc = src_index.get(sref)
            if (ver in ("(devel)", "") or not parse_semver(ver)) and sc:
                sc_commit = cdx.get_prop(sc, "o5g:git-commit") or ""
                if commit and sc_commit.startswith(commit[:8]):
                    ver, basis = sc["version"], f"matched source commit {commit[:8]}"
            if ver in ("(devel)", ""):
                ver, basis = (f"v0.0.0-{commit[:12]}" if commit else "unknown"), "no module version in binary"
            ref = cdx.safe_ref("o5g:bin", ipath)
            info = elf.parse(hpath)
            c = {"type": "application", "bom-ref": ref, "name": nf, "version": ver,
                 "purl": gomod.golang_purl(bi.main.path, ver if parse_semver(ver) else None),
                 "hashes": [{"alg": "SHA-256", "content": elf.sha256(hpath)}],
                 "properties": cdx.props(nf=nf, path=ipath, go_module=bi.main.path, go_version=bi.go_version,
                                         version_basis=basis, free5gc_version=umb, commit_hash=commit,
                                         build_time=ldx.get("github.com/free5gc/util/version.BUILD_TIME"),
                                         cgo_enabled=bi.settings.get("CGO_ENABLED"),
                                         vcs_revision=bi.settings.get("vcs.revision"),
                                         vcs_modified=bi.settings.get("vcs.modified"),
                                         trimpath=bi.settings.get("-trimpath"), goarch=bi.settings.get("GOARCH"),
                                         nx=info.nx if info else None, pie=info.pie if info else None,
                                         cpe_product=[f"free5gc:{nf}"] + (["free5gc:go-upf"] if nf == "upf" else []))}
            if parse_semver(ver.lstrip("v")):
                c["cpe"] = cpemap.cpe23(f"free5gc:{nf}", ver.lstrip("v"))
            if sc and source_bom:
                c["externalReferences"] = [{"type": "bom", "url": cdx.link_to(source_bom, sref),
                                            "comment": "source-SBOM counterpart"}]
            owner = rfs.owner_of(ipath)
            if owner and owner in pkg_ref:
                comps[pkg_ref[owner]].setdefault("components", []).append(c)
            else:
                comps[ref] = c
            ds = set()
            gv = gobin.go_version_semver(bi.go_version)
            if gv:
                sref_std = cdx.safe_ref("go", f"stdlib@{gv}")
                comps.setdefault(sref_std, {"type": "library", "bom-ref": sref_std, "group": "golang", "name": "stdlib",
                                            "version": gv, "purl": f"pkg:golang/stdlib@{gv}",
                                            "description": "Go standard library compiled into the binary",
                                            "properties": cdx.props(go_module="stdlib")})
                ds.add(sref_std)
                mod_users.setdefault(sref_std, set()).add(nf)
            for dpd in bi.deps:
                path = dpd.replace_path if dpd.replace_path and not dpd.replace_path.startswith((".", "/")) else dpd.path
                v = dpd.replace_version or dpd.version
                mref = cdx.safe_ref("go", f"{path}@{v}")
                if mref not in comps:
                    first = path.startswith(ORG)
                    m = {"type": "library", "bom-ref": mref, "name": path, "version": v, "scope": "required",
                         "purl": gomod.golang_purl(path, v),
                         "properties": cdx.props(go_module=path, first_party=first or None, go_sum=dpd.sum or None,
                                                 replaces=f"{dpd.path}@{dpd.version}" if dpd.replace_path else None,
                                                 cpe_product=[f"free5gc:{path.rsplit('/', 1)[-1]}"] if first else None)}
                    if first and parse_semver(v.lstrip("v")):
                        m["cpe"] = cpemap.cpe23(f"free5gc:{path.rsplit('/', 1)[-1]}", v.lstrip("v"))
                    s_ref = src_mods.get((path, v))
                    if s_ref and source_bom:
                        m["externalReferences"] = [{"type": "bom", "url": cdx.link_to(source_bom, s_ref),
                                                    "comment": "declared in source go.mod"}]
                    comps[mref] = m
                ds.add(mref)
                mod_users.setdefault(mref, set()).add(nf)
            deps_of[ref] = ds

        upf_refs = [r for r, ds in deps_of.items() if "o5g:bin" in r and any(
            cdx.get_prop(c, "o5g:nf") == "upf" for c in [_find(comps, r)] if c)]
        for ipath, info in kmods:
            ver = info.get("version", "")
            ref = cdx.safe_ref("o5g:kmod", ipath)
            comps[ref] = {"type": "device-driver", "bom-ref": ref, "name": "gtp5g", "version": ver or "unknown",
                          "purl": f"pkg:github/free5gc/gtp5g@v{ver}" if ver else "pkg:github/free5gc/gtp5g",
                          "properties": cdx.props(path=ipath, vermagic=info.get("vermagic"),
                                                  srcversion=info.get("srcversion"), license=info.get("license"),
                                                  cpe_product="free5gc:gtp5g", used_by_nf="upf")}
            if ver and parse_semver(ver):
                comps[ref]["cpe"] = cpemap.cpe23("free5gc:gtp5g", ver)
            if source_bom and "o5g:ext:gtp5g" in src_index:
                comps[ref]["externalReferences"] = [{"type": "bom", "url": cdx.link_to(source_bom, "o5g:ext:gtp5g"),
                                                     "comment": "source-SBOM requirement"}]
            for u in upf_refs:
                deps_of[u].add(ref)

        for mref, users in mod_users.items():
            comps[mref]["properties"] += cdx.props(used_by_nf=sorted(users), runtime_closure=True)

        umb = max(set(umbrella_versions), key=umbrella_versions.count) if umbrella_versions else None
        umb_sem, _ = describe_to_semver(umb)
        os_comp = None
        if distro:
            os_comp = {"type": "operating-system", "bom-ref": cdx.safe_ref("os", distro, distro_ver or "unknown"),
                       "name": distro, "version": distro_ver or "unknown"}
            comps[os_comp["bom-ref"]] = os_comp
        meta_c = artifact_metadata(kind, name, image, rfs, umb_sem or umb, source_bom, default_name="free5gc-binaries",
                                   label="free5GC", version_prop={"free5gc_version": umb_sem or umb,
                                                                  "free5gc_describe": umb})
        meta_c["properties"] += cdx.props(product=self.key)
        bom = cdx.new_bom(meta_c, lifecycle="post-build" if kind == "deb" else "operations",
                          properties=cdx.props(layer="artifact", artifact_kind=kind, product=self.key))
        for ref, ds in deps_of.items():
            cdx.add_dependency(bom, ref, ds)
        top = list(deps_of) + ([os_comp["bom-ref"]] if os_comp else [])
        cdx.add_dependency(bom, "o5g:artifact", top)
        bom["components"] = sorted(comps.values(), key=lambda c: (c["type"] == "operating-system", c["bom-ref"]))
        return cdx.finalize(bom)

    # ------------------------------------------------------------------ deployment
    def collect_instances(self, config_paths, fd_dirs, pol, enabled_units):
        files: list[Path] = []
        for cp in config_paths:
            p = Path(cp)
            if p.is_dir():
                files += [f for f in sorted(p.glob("*.yaml")) + sorted(p.glob("*.yml"))
                          if ".test" not in f.name and "testulcl" not in f.name]
            elif p.exists():
                files.append(p)
        insts, oauth = [], False
        for f in files:
            data = yaml.safe_load(f.read_text(errors="replace")) or {}
            if not isinstance(data, dict):
                continue
            nf = self._nf_of_file(f, data)
            if not nf:
                continue
            inst = Instance(name=re.sub(r"cfg$", "", f.stem.split(".")[0]) or nf, nf=nf, config_file=str(f))
            if inst.name == "webui":
                inst.name = "webconsole"
            sel = {inst.name, nf}
            if pol.get("include") and not (sel & set(pol["include"])):
                continue
            if sel & set(pol.get("exclude") or []):
                continue
            if enabled_units is not None and not (sel & enabled_units or {f"free5gc-{nf}"} & enabled_units):
                continue
            cfg = data.get("configuration") if isinstance(data.get("configuration"), dict) else data
            oauth |= self._parse(inst, nf, cfg)
            insts.append(inst)
        if oauth:
            for inst in insts:
                sbi_eps = [ep for ep in inst.endpoints if ep.iface == "sbi"]
                for ep in sbi_eps:
                    ep.authenticated = True
                if sbi_eps:
                    inst.notes.append("SBI requires OAuth2 access tokens issued by the NRF (nrf sbi.oauth: true)")
        return insts

    @staticmethod
    def _nf_of_file(f: Path, data: dict) -> str | None:
        stem = f.stem.split(".")[0].lower()
        m = re.match(r"^([a-z0-9]+?)cfg$", stem)
        cand = m.group(1) if m else stem
        if cand in ("webui", "webconsole"):
            return "webconsole"
        if cand in NFS:
            return cand
        desc = str((data.get("info") or {}).get("description") or data.get("description") or "")
        m = re.match(r"^\s*(\w+)\s+initial local configuration", desc, re.I)
        if m:
            n = m.group(1).lower()
            return "webconsole" if n == "webui" else (n if n in NFS else None)
        return None

    def _parse(self, inst: Instance, nf: str, c: dict) -> bool:
        """Fill endpoints/peers; return True if this config enables OAuth2 (NRF)."""
        ci = {k.lower(): v for k, v in c.items()}
        g = lambda *keys, d=None: next((ci[k.lower()] for k in keys if k.lower() in ci), d)  # noqa: E731
        oauth = False
        sbi = g("sbi")
        if isinstance(sbi, dict):
            scheme = sbi.get("scheme", "http")
            host = str(sbi.get("bindingIPv4") or sbi.get("registerIPv4") or "0.0.0.0")
            port = int(sbi.get("port") or self.default_sbi_port)
            inst.endpoints.append(Endpoint("sbi", host, port, scheme, tls=scheme == "https",
                                           binds_all=host in ("0.0.0.0", "::")))
            oauth = bool(sbi.get("oauth")) and nf == "nrf"
        nrf = g("nrfUri")
        if nrf:
            from ..deployment import _uri_peer
            p = _uri_peer("sbi", str(nrf), "nrf", {})
            if p:
                inst.peers.append(p)
        for key in ("mongodb",):
            mdb = g(key)
            if isinstance(mdb, dict) and mdb.get("url"):
                inst.peers.append(_db_peer(mdb["url"]))
        if g("MongoDBUrl"):
            inst.peers.append(_db_peer(g("MongoDBUrl")))
        if nf == "amf":
            port = int(g("ngapPort", d=38412))
            for ip in _as_list(g("ngapIpList")) or ["0.0.0.0"]:
                inst.endpoints.append(Endpoint("ngap", str(ip), port, "sctp", binds_all=str(ip) in ("0.0.0.0", "::")))
        if nf == "smf":
            pf = g("pfcp") or {}
            if isinstance(pf, dict):
                h = str(pf.get("listenAddr") or pf.get("addr") or pf.get("nodeID") or "0.0.0.0")
                inst.endpoints.append(Endpoint("pfcp", h, int(pf.get("port") or 8805), "udp"))
            up = ((g("userplaneInformation") or {}).get("upNodes") or {})
            for nm, node in up.items():
                if isinstance(node, dict) and str(node.get("type", "")).upper() == "UPF":
                    h = str(node.get("addr") or node.get("nodeID"))
                    inst.peers.append(Peer("pfcp", h, 8805, "udp", role=f"upf:{nm}"))
        if nf == "upf":
            pf = c.get("pfcp") or {}
            if isinstance(pf, dict) and (pf.get("addr") or pf.get("nodeID")):
                inst.endpoints.append(Endpoint("pfcp", str(pf.get("addr") or pf.get("nodeID")), 8805, "udp"))
            gt = c.get("gtpu") or {}
            for it in _as_list(gt.get("ifList") if isinstance(gt, dict) else None):
                if isinstance(it, dict) and it.get("addr"):
                    inst.endpoints.append(Endpoint("gtpu", str(it["addr"]), 2152, "udp"))
                    inst.notes.append(f"GTP-U {it.get('type', '')} on {it['addr']} (forwarder "
                                      f"{gt.get('forwarder', 'gtp5g')})")
        if nf in ("n3iwf", "tngf"):
            ike = g("ikeBindAddress")
            if ike:
                for port in (500, 4500):
                    inst.endpoints.append(Endpoint("ike", str(ike), port, "udp"))
            tun = g("ipSecTunnelAddress", "IPSecTunnelAddress", "IPSecInterfaceAddress")
            nas_port = g("nasTcpPort")
            if tun and nas_port:
                inst.endpoints.append(Endpoint("nwu", str(tun), int(nas_port), "tcp"))
            gtpb = g("n3iwfGtpBindAddress", "GTPBindAddress")
            if gtpb:
                inst.endpoints.append(Endpoint("gtpu", str(gtpb), 2152, "udp"))
            rad = g("RadiusBindAddress")
            if rad:
                inst.endpoints.append(Endpoint("radius", str(rad), 1812, "udp"))
                inst.notes.append("RADIUS shared secret configured in plaintext config" if g("RadiusSecret") else "")
            for a in _as_list(g("amfSCTPAddresses")):
                if isinstance(a, dict):
                    al = {k.lower(): v for k, v in a.items()}
                    for ip in _as_list(al.get("ip")):
                        inst.peers.append(Peer("ngap", str(ip), int(al.get("port") or 38412), "sctp", role="amf"))
        if nf == "chf":
            for key in ("abmfDiameter", "rfDiameter"):
                d = g(key)
                if isinstance(d, dict) and d.get("hostIPv4"):
                    tls = str(d.get("protocol", "tcp")).lower() in ("tls", "sctp+tls", "tcp+tls")
                    inst.endpoints.append(Endpoint("diameter", str(d["hostIPv4"]), int(d.get("port") or 3868),
                                                   "diameter", tls=tls, authenticated=tls))
            cgf = g("cgf")
            if isinstance(cgf, dict) and cgf.get("enable", True) and cgf.get("hostIPv4"):
                inst.peers.append(Peer("ftp", str(cgf["hostIPv4"]), int(cgf.get("port") or 2121), "ftp", role="cgf"))
        if nf == "webconsole":
            ws = g("webServer")
            if isinstance(ws, dict):
                h = str(ws.get("ipv4Address") or "0.0.0.0")
                inst.endpoints.append(Endpoint("webui", h, int(ws.get("port") or 5000), ws.get("scheme", "http"),
                                               tls=ws.get("scheme") == "https", authenticated=True,
                                               binds_all=h in ("0.0.0.0", "::")))
                inst.notes.append("web console requires an application login (JWT); default credentials must be changed")
            bs = g("billingServer")
            if isinstance(bs, dict) and bs.get("enable", True):
                h = str(bs.get("hostIPv4") or "0.0.0.0")
                inst.endpoints.append(Endpoint("ftp", h, int(bs.get("listenPort") or 2121), "ftp",
                                               binds_all=h in ("0.0.0.0", "::")))
        inst.notes = [n for n in inst.notes if n]
        return oauth


def _db_peer(url: str) -> Peer:
    from urllib.parse import urlparse
    u = urlparse(str(url))
    return Peer("db", u.hostname or "localhost", u.port or 27017, u.scheme or "mongodb", "mongodb",
                authenticated=bool(u.username))


def _find(comps: dict, ref: str) -> dict | None:
    if ref in comps:
        return comps[ref]
    for c in comps.values():
        for n in c.get("components", []) or []:
            if n.get("bom-ref") == ref:
                return n
    return None
