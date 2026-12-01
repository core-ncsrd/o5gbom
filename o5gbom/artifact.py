"""Artifact SBOMs: what is actually shipped (.deb set, root filesystem or container image)."""
from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import quote

from . import cdx, cpemap, elf
from .nf import nf_of_binary
from .rootfs import ImageMeta, Package, RootFS
from .versions import has_distro_revision, upstream_version

O5G_ELF_RE = re.compile(r"(^open5gs-[a-z0-9]+d$)|(^libogs[\w\-]*\.so)|(^libfd(core|proto)\.so)|(^lib\w*prom\w*\.so)|(\.fdx$)")


def _deb_purl(p: Package, distro: str, distro_ver: str) -> str:
    q = [f"arch={p.arch}"] if p.arch else []
    if distro_ver:
        q.append(f"distro={distro}-{distro_ver}")
    elif distro:
        q.append(f"distro={distro}")
    ns = distro or "debian"
    t = "apk" if p.manager == "apk" else "deb"
    return f"pkg:{t}/{ns}/{quote(p.name)}@{quote(p.version, safe='.+~-')}" + ("?" + "&".join(q) if q else "")


def _source_ref_for(name: str, src_refs: set[str]) -> str | None:
    """Map an Open5GS ELF file name to the bom-ref of its source-SBOM counterpart."""
    nf = nf_of_binary(name)
    if nf:
        r = f"o5g:nf:{nf}"
        return r if r in src_refs else None
    m = re.match(r"^lib(ogs[\w\-]*?)\.so", name)
    if m:
        r = f"o5g:lib:{m.group(1)}"
        return r if r in src_refs else None
    if name.startswith(("libfdcore", "libfdproto")) or name.endswith(".fdx"):
        r = "o5g:subproject:freeDiameter"
        return r if r in src_refs else None
    if "prom" in name:
        for r in ("o5g:subproject:prometheus-client-c", "o5g:lib:void_prom"):
            if r in src_refs:
                return r
    return None


def _dep_names(depends: str) -> list[list[str]]:
    out = []
    for clause in filter(None, (c.strip() for c in depends.split(","))):
        alts = []
        for alt in clause.split("|"):
            n = re.split(r"[\s(\[<>=:]", alt.strip(), maxsplit=1)[0]
            if n:
                alts.append(n)
        if alts:
            out.append(alts)
    return out


def build_artifact_sbom(rfs: RootFS, *, kind: str, name: str | None = None, source_bom: dict | None = None,
                        image: ImageMeta | None = None, cpe_map: dict | None = None,
                        all_packages: bool = True, resolve_with: RootFS | None = None) -> dict:
    """kind: 'deb' | 'rootfs' | 'image'. ``resolve_with``: extra rootfs to resolve sonames the
    artifact itself does not provide (useful for a bare .deb set)."""
    cpe_map = cpe_map or cpemap.load_map(None)
    distro = rfs.os_release.get("ID", "") or (resolve_with.os_release.get("ID", "") if resolve_with else "")
    distro_ver = rfs.os_release.get("VERSION_ID", "") or (resolve_with.os_release.get("VERSION_ID", "") if resolve_with else "")
    src_refs = {c["bom-ref"] for c in cdx.iter_components(source_bom)} if source_bom else set()

    # ---------------------------------------------------------------- find Open5GS ELFs
    elfs: dict[str, elf.ElfInfo] = {}          # canonical in-image path -> info
    for ipath, hpath in rfs.walk_files():
        base = os.path.basename(ipath)
        if not O5G_ELF_RE.search(base) or os.path.islink(hpath):
            continue
        if base.startswith("lib") and "prom" in base and not ("/open5gs" in ipath or base.startswith("libprom")):
            continue
        info = elf.parse(hpath)
        if info:
            elfs[ipath] = info

    # ---------------------------------------------------------------- resolve runtime closure
    parsed: dict[str, elf.ElfInfo | None] = {}
    edges: dict[str, set[str]] = {}            # elf path -> resolved lib paths
    unresolved: dict[str, set[str]] = {}
    where: dict[str, RootFS] = {}

    def parse_in(fs: RootFS, path: str) -> elf.ElfInfo | None:
        key = f"{id(fs)}:{path}"
        if key not in parsed:
            hp = fs.safe_path(path)
            parsed[key] = elf.parse(hp) if hp and hp.is_file() else None
        return parsed[key]

    queue = [(p, rfs) for p in elfs]
    seen = set()
    while queue:
        path, fs = queue.pop()
        if (path, id(fs)) in seen:
            continue
        seen.add((path, id(fs)))
        info = elfs.get(path) if fs is rfs and path in elfs else parse_in(fs, path)
        if not info:
            continue
        where.setdefault(path, fs)
        origin = str(Path(path).parent)
        for so in info.needed:
            hit, hit_fs = rfs.resolve_soname(so, origin, info.rpath, info.runpath), rfs
            if not hit and resolve_with:
                hit, hit_fs = resolve_with.resolve_soname(so, origin, info.rpath, info.runpath), resolve_with
            if not hit:
                unresolved.setdefault(path, set()).add(so)
                continue
            hit = hit_fs.canonical(hit)
            edges.setdefault(path, set()).add(hit)
            where.setdefault(hit, hit_fs)
            queue.append((hit, hit_fs))

    def owner(path: str) -> tuple[RootFS, Package] | None:
        fs = where.get(path, rfs)
        k = fs.owner_of(path)
        if k:
            return fs, fs.packages[k]
        if fs is rfs and resolve_with:
            k = resolve_with.owner_of(path)
            if k:
                return resolve_with, resolve_with.packages[k]
        return None

    # ---------------------------------------------------------------- open5gs version
    o5g_version = None
    for p, _ in elfs.items():
        if nf_of_binary(os.path.basename(p)):
            o = owner(p)
            if o:
                o5g_version = upstream_version(o[1].version)
                break
    if not o5g_version:
        for p in elfs:
            m = re.match(r"libogscore\.so\.(\d+\.\d+\.\d+)$", os.path.basename(p))
            if m:
                o5g_version = m.group(1)
                break
    if not o5g_version and source_bom:
        o5g_version = source_bom["metadata"]["component"].get("version")

    # ---------------------------------------------------------------- components
    comps: dict[str, dict] = {}
    pkg_ref: dict[tuple[int, str], str] = {}

    def package_component(fs: RootFS, p: Package) -> str:
        k = (id(fs), p.key)
        if k in pkg_ref:
            return pkg_ref[k]
        c = make_package_component(fs, p, distro, distro_ver, cpe_map, fs is rfs)
        comps[c["bom-ref"]] = c
        pkg_ref[k] = c["bom-ref"]
        return c["bom-ref"]

    if all_packages:
        for p in rfs.packages.values():
            package_component(rfs, p)

    elf_ref: dict[str, str] = {}
    for path, info in sorted(elfs.items()):
        base = os.path.basename(path)
        ref = cdx.safe_ref("o5g:elf", path)
        elf_ref[path] = ref
        nf = nf_of_binary(base)
        hp = rfs.safe_path(path)
        c = {"type": "application" if info.is_executable else "library", "bom-ref": ref, "name": base,
             "version": o5g_version or "unknown",
             "hashes": [{"alg": "SHA-256", "content": elf.sha256(hp)}],
             "properties": cdx.props(path=path, nf=nf, build_id=info.build_id, soname=info.soname,
                                     needed=info.needed, machine=elf.MACHINES.get(info.machine, info.machine),
                                     nx=info.nx, relro=info.relro, pie=info.pie,
                                     stack_protector=info.stack_protector, fortify=info.fortify,
                                     runpath=info.runpath or info.rpath,
                                     dlopen_plugin=True if base.endswith(".fdx") else None,
                                     unresolved_needed=sorted(unresolved.get(path, [])))}
        if o5g_version and (nf or base.startswith("libogs")):
            c["cpe"] = cpemap.cpe23("open5gs:open5gs", o5g_version)
        sref = _source_ref_for(base, src_refs)
        if sref and source_bom:
            c["externalReferences"] = [{"type": "bom", "url": cdx.link_to(source_bom, sref),
                                        "comment": "source-SBOM counterpart"}]
        o = owner(path)
        if o:
            parent = comps[package_component(*o)]
            parent.setdefault("components", []).append(c)
        else:
            comps[ref] = c

    # third-party libraries in the Open5GS runtime closure
    closure_pkgs: dict[str, dict] = {}
    for src, libs in edges.items():
        src_info = elfs.get(src) or parse_in(where.get(src, rfs), src)
        for lib in libs:
            if lib in elfs:
                continue
            o = owner(lib)
            if not o:
                ref = cdx.safe_ref("file", lib)
                comps.setdefault(ref, {"type": "file", "bom-ref": ref, "name": os.path.basename(lib),
                                       "properties": cdx.props(path=lib, note="not owned by any package")})
                continue
            ref = package_component(*o)
            ent = closure_pkgs.setdefault(ref, {"used_by": set(), "symbols": set()})
            if src in elfs:
                ent["used_by"].add(os.path.basename(src))
                linfo = parse_in(where.get(lib, rfs), lib)
                if linfo and src_info:
                    ent["symbols"] |= (src_info.imports & linfo.exports)
            else:
                ent.setdefault("indirect", True)

    # which NF binaries (transitively) load each package
    used_by_nf: dict[str, set[str]] = {}
    for path in elfs:
        nf = nf_of_binary(os.path.basename(path))
        if not nf:
            continue
        stack, seen_l = [path], {path}
        while stack:
            cur = stack.pop()
            for lib in edges.get(cur, ()):
                if lib in seen_l:
                    continue
                seen_l.add(lib)
                stack.append(lib)
                if lib not in elfs:
                    o = owner(lib)
                    if o:
                        used_by_nf.setdefault(package_component(*o), set()).add(nf)
    for ref in used_by_nf:
        closure_pkgs.setdefault(ref, {"used_by": set(), "symbols": set()})

    for ref, ent in closure_pkgs.items():
        c = comps[ref]
        c["properties"] += cdx.props(runtime_closure=True,
                                     used_by_nf=sorted(used_by_nf.get(ref, ())) or None,
                                     used_by=sorted(ent["used_by"]) or None,
                                     imported_symbol=sorted(ent["symbols"]) or None,
                                     indirect_only=True if not ent["used_by"] else None)

    # ---------------------------------------------------------------- metadata component
    os_comp = None
    if distro:
        os_comp = {"type": "operating-system", "bom-ref": cdx.safe_ref("os", distro, distro_ver or "unknown"),
                   "name": distro, "version": distro_ver or "unknown",
                   "description": rfs.os_release.get("PRETTY_NAME") or (resolve_with.os_release.get("PRETTY_NAME")
                                                                        if resolve_with else None) or distro}
        if not os_comp["description"]:
            os_comp.pop("description")
        comps[os_comp["bom-ref"]] = os_comp

    meta_c = artifact_metadata(kind, name, image, rfs, o5g_version, source_bom,
                               default_name="open5gs-deb-set", label="Open5GS",
                               version_prop={"open5gs_version": o5g_version})
    bom = cdx.new_bom(meta_c, lifecycle="post-build" if kind == "deb" else "operations",
                      properties=cdx.props(layer="artifact", artifact_kind=kind))

    # ---------------------------------------------------------------- dependencies
    name_index: dict[str, str] = {}
    for (fsid, key), ref in pkg_ref.items():
        name_index.setdefault(key.split(":")[0], ref)
    for (fsid, key), ref in list(pkg_ref.items()):
        fs = rfs if fsid == id(rfs) else resolve_with
        p = fs.packages[key] if fs else None
        if not p or not p.depends:
            continue
        ds = []
        for alts in _dep_names(p.depends):
            hit = next((name_index[a] for a in alts if a in name_index), None)
            if hit:
                ds.append(hit)
        cdx.add_dependency(bom, ref, ds)
    for path, ref in elf_ref.items():
        ds = []
        for lib in edges.get(path, ()):
            if lib in elf_ref:
                ds.append(elf_ref[lib])
            else:
                o = owner(lib)
                ds.append(package_component(*o) if o else cdx.safe_ref("file", lib))
        cdx.add_dependency(bom, ref, ds)
    top = [elf_ref[p] for p in elf_ref if nf_of_binary(os.path.basename(p))]
    if os_comp:
        top.append(os_comp["bom-ref"])
    cdx.add_dependency(bom, "o5g:artifact", top)

    bom["components"] = sorted(comps.values(), key=lambda c: (c["type"] == "operating-system", c["bom-ref"]))
    return cdx.finalize(bom)


def make_package_component(fs: RootFS, p: Package, distro: str, distro_ver: str, cpe_map: dict,
                           in_artifact: bool = True) -> dict:
    d = fs.os_release.get("ID", "") or distro
    dv = fs.os_release.get("VERSION_ID", "") or distro_ver
    purl = _deb_purl(p, d, dv)
    uv = upstream_version(p.version)
    cpes = cpemap.lookup(cpe_map, p.source, p.name)
    if p.source == "open5gs" or p.name.startswith("open5gs"):
        cpes = cpemap.lookup(cpe_map, "open5gs")
    c = {"type": "library" if p.name.startswith("lib") else "application", "bom-ref": cdx.safe_ref(purl),
         "name": p.name, "version": p.version, "purl": purl,
         "properties": cdx.props(package_manager=p.manager, source_package=p.source,
                                 source_version=p.source_version if p.source_version != p.version else None,
                                 upstream_version=uv, distro_revision=has_distro_revision(p.version),
                                 cpe_product=cpes, origin=("artifact" if in_artifact else "resolve-root"),
                                 deb_file=os.path.basename(p.from_file) if p.from_file else None)}
    if cpes:
        c["cpe"] = cpemap.cpe23(cpes[0], uv)
    if p.maintainer:
        c["supplier"] = {"name": p.maintainer}
    if p.license:
        c["licenses"] = [{"expression": p.license}] if " " in p.license else [{"license": {"name": p.license}}]
    return c


def artifact_metadata(kind: str, name: str | None, image: ImageMeta | None, rfs: RootFS, version: str | None,
                      source_bom: dict | None, *, default_name: str, label: str, version_prop: dict) -> dict:
    if kind == "image" and image:
        nm = name or (image.repo_tags[0] if image.repo_tags else Path(image.ref).name)
        digest = image.manifest_digest or image.config_digest
        repo = nm.split(":")[0] if ":" in nm.split("/")[-1] else nm
        meta_c = {"type": "container", "bom-ref": "o5g:artifact", "name": nm, "version": digest or "unknown",
                  "properties": cdx.props(image_config_digest=image.config_digest,
                                          image_manifest_digest=image.manifest_digest,
                                          image_os=image.os, image_arch=image.architecture,
                                          image_entrypoint=" ".join(image.entrypoint) if image.entrypoint else None,
                                          image_cmd=" ".join(image.cmd) if image.cmd else None,
                                          image_layer_count=len(image.layers),
                                          **{f"label_{k}": v for k, v in list(image.labels.items())[:20]})}
        if digest:
            meta_c["purl"] = (f"pkg:oci/{quote(repo.split('/')[-1])}@{quote(digest, safe='')}" +
                              (f"?repository_url={quote(repo, safe='/.:')}" if "/" in repo else ""))
    elif kind == "deb":
        meta_c = {"type": "application", "bom-ref": "o5g:artifact", "name": name or default_name,
                  "version": version or "unknown", "description": f"{label} binary packages ({rfs.label})"}
    else:
        meta_c = {"type": "platform", "bom-ref": "o5g:artifact", "name": name or str(rfs.root),
                  "version": version or "unknown", "description": f"Root filesystem with {label} installed"}
    if source_bom:
        meta_c.setdefault("externalReferences", []).append(
            {"type": "bom", "url": cdx.link_to(source_bom), "comment": f"{label} source SBOM"})
    meta_c.setdefault("properties", [])
    meta_c["properties"] += cdx.props(artifact_kind=kind, **version_prop)
    return meta_c
