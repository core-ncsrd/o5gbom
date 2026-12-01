"""Command-line interface.

  Products: Open5GS and free5GC (auto-detected from --src; --product to force).

  o5gbom all        --src DIR [--deb F ...] [--rootfs DIR] [--image TAR] [--image-ref REF]
                    [--config DIR] [--policy F] [--nvd] [--cve-file F] -o OUTDIR
  o5gbom source     --src DIR -o source.cdx.json [--webui-out webui.cdx.json]
  o5gbom artifact   (--deb F ... | --rootfs DIR | --image TAR | --image-ref REF) --source-bom F -o out.cdx.json
  o5gbom deployment --config DIR [--policy F] [--artifact-bom F ...] [--source-bom F] -o out.cdx.json
  o5gbom vex        --source-bom F [--artifact-bom F ...] [--deployment-bom F] [--nvd | --cve-file F] -o OUTDIR
  o5gbom validate   FILE ...            (schema + BOM-Link resolution)
  o5gbom nvd-fetch  --product vendor:product | --keyword K -o nvd.json   (save NVD data for offline use)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
from collections import Counter
from pathlib import Path

from . import __version__, cdx, cpemap, deployment, nvd, osv, products, rootfs, vex, vex_modules


def log(msg: str) -> None:
    print(f"[o5gbom] {msg}", file=sys.stderr)


def _registry(args, out: Path) -> cdx.Registry:
    state = getattr(args, "state", None) or (out if out.is_dir() or not out.suffix else out.parent) / ".o5gbom-state.json"
    return cdx.Registry(state)


def _write(bom: dict, path: Path, check: bool = True) -> None:
    if check:
        errs = cdx.validate(bom)
        if errs and errs[0].startswith("jsonschema not installed"):
            if not getattr(_write, "_warned", False):
                log("note: install 'jsonschema' to validate output against the CycloneDX 1.6 schema")
                _write._warned = True  # type: ignore[attr-defined]
        elif errs:
            log(f"WARNING {path.name}: {len(errs)} schema issue(s), first: {errs[0]}")
    cdx.write_bom(bom, path)
    log(f"wrote {path}  (serial {bom['serialNumber']} v{bom['version']})")


# --------------------------------------------------------------------------- builders shared by commands
def profile_of(args, *boms):
    if getattr(args, "product", None) and args.product != "auto":
        return products.get(args.product)
    if getattr(args, "src", None):
        return products.detect(args.src)
    for b in boms:
        if b:
            return products.from_bom(b)
    return products.get("open5gs")


def make_source(args, reg: cdx.Registry, cpe_map, profile) -> tuple[dict, dict | None]:
    opts = {"no_webui": getattr(args, "no_webui", False), "webui_dev": getattr(args, "webui_dev", False),
            "resolve_tags": getattr(args, "resolve_tags", False), "product_version": getattr(args, "product_version", None)}
    out = profile.build_source(args.src, cpe_map=cpe_map, assign=reg.assign, opts=opts)
    return out["source"], out.get("webui")


def make_artifacts(args, reg: cdx.Registry, src: dict | None, cpe_map, tmp: Path, profile) -> list[tuple[str, dict]]:
    out: list[tuple[str, dict]] = []
    resolve = rootfs.RootFS(args.resolve_root) if getattr(args, "resolve_root", None) else None
    all_pk = not getattr(args, "closure_only", False)
    if getattr(args, "deb", None):
        stage = tmp / "debs"
        stage.mkdir(parents=True, exist_ok=True)
        rfs = rootfs.rootfs_from_debs(args.deb, stage)
        b = profile.build_artifact(rfs, kind="deb", name=args.name or f"{profile.key}-debs", source_bom=src,
                                   cpe_map=cpe_map, resolve_with=resolve, all_packages=all_pk)
        reg.assign("artifact:deb:" + (args.name or f"{profile.key}-debs"), b)
        out.append(("debs", b))
    for i, d in enumerate(getattr(args, "rootfs", None) or []):
        rfs = rootfs.RootFS(d)
        b = profile.build_artifact(rfs, kind="rootfs", name=args.name or str(Path(d).resolve()),
                                   source_bom=src, cpe_map=cpe_map, resolve_with=resolve, all_packages=all_pk)
        reg.assign(f"artifact:rootfs:{Path(d).resolve()}", b)
        out.append((f"rootfs-{i + 1}" if i else "rootfs", b))
    images = list(getattr(args, "image", None) or [])
    for ref in getattr(args, "image_ref", None) or []:
        tarp = tmp / (re.sub(r"[^A-Za-z0-9_.-]", "_", ref) + ".tar")
        log(f"saving image {ref}")
        rootfs.docker_save(ref, tarp)
        images.append(str(tarp))
    for i, img in enumerate(images):
        dest = tmp / f"img{i}"
        log(f"extracting {img}")
        meta = rootfs.extract_image(img, dest)
        b = profile.build_artifact(rootfs.RootFS(dest), kind="image", image=meta, source_bom=src,
                                   cpe_map=cpe_map, resolve_with=resolve, all_packages=all_pk)
        key = (meta.repo_tags[0] if meta.repo_tags else meta.config_digest) or img
        reg.assign(f"artifact:image:{key}", b)
        slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", (meta.repo_tags[0] if meta.repo_tags else Path(img).stem))
        out.append((f"image-{slug}", b))
    return out


def make_deployment(args, reg: cdx.Registry, src: dict | None, arts: list[dict], profile) -> dict | None:
    if not getattr(args, "config", None):
        return None
    pol = deployment.load_policy(args.policy)
    if args.exclude:
        pol["exclude"] = list(pol.get("exclude") or []) + args.exclude.split(",")
    if args.include:
        pol["include"] = args.include.split(",")
    if args.site:
        pol["site"] = args.site
    units = deployment.systemd_enabled_units(args.systemd_root) if args.systemd_root else None
    inst = profile.collect_instances(args.config, args.fd_dir, pol, units)
    if not inst:
        log("WARNING: no Open5GS NF configuration found")
    svc_art = {}
    for spec in args.service_artifact or []:
        k, _, f = spec.partition("=")
        svc_art[k] = cdx.load_bom(f)
    b = deployment.build_deployment_bom(inst, pol=pol, artifact_boms=arts, source_bom=src, service_artifact=svc_art,
                                        profile=profile)
    reg.assign(f"deployment:{pol.get('site')}", b)
    return b


def make_vuln_source(args) -> nvd.VulnSource:
    offline = nvd.load_cve_files(args.cve_file) if args.cve_file else {}
    client = None
    if args.nvd or args.nvd_api_key or os.environ.get("NVD_API_KEY") and not args.no_nvd:
        client = nvd.NVDClient(args.nvd_api_key, cache_dir=args.nvd_cache, offline=args.nvd_offline, base_url=args.nvd_url,
                               cache_ttl=args.nvd_cache_ttl * 3600, log=log)
        log(f"NVD API enabled ({'with' if client.api_key else 'without'} API key; "
            f"{client.limit} requests / 30 s; cache {args.nvd_cache})")
    osv_client = None
    osv_off = osv.load_osv_files(args.osv_file) if getattr(args, "osv_file", None) else {}
    if getattr(args, "osv", False):
        osv_client = osv.OSVClient(base_url=args.osv_url, cache_dir=args.osv_cache, offline=args.nvd_offline,
                                   cache_ttl=args.nvd_cache_ttl * 3600, log=log)
        log(f"OSV API enabled ({args.osv_url})")
    if osv_off:
        log(f"loaded {len(osv_off)} OSV records")
    if not client and not offline and not osv_client and not osv_off:
        log("no vulnerability source (use --nvd / --osv and/or --cve-file / --osv-file); VEX will be empty")
    return nvd.VulnSource(client, offline, osv_client, osv_off)


def make_vex(args, reg, src, arts, dep, vs, profile) -> dict[str, dict]:
    opts = vex.Options(include_resolved=not args.no_resolved, trust_symbol_reachability=args.trust_symbol_reachability,
                       all_packages=args.vex_all_packages, keyword_search=not args.no_keyword_search)
    eng = (vex_modules.ModuleVexEngine(profile, src, vs, opts) if profile.versioning == "module"
           else vex.VexEngine(src, vs, opts))
    out = {"vex-product": eng.product_vex()}
    reg.assign("vex:product", out["vex-product"])
    pairs = []
    for name, a in arts:
        v = eng.artifact_vex(a)
        reg.assign(f"vex:artifact:{name}", v)
        out[f"vex-artifact-{name}"] = v
        pairs.append((a, v))
    if dep:
        out["vex-deployment"] = eng.deployment_vex(dep, pairs)
        reg.assign("vex:deployment", out["vex-deployment"])
    for e in vs.errors:
        log(f"WARNING vulnerability source: {e}")
    if vs.client:
        log(f"NVD requests made: {vs.client.requests_made}")
    if vs.osv_client:
        log(f"OSV requests made: {vs.osv_client.requests_made}")
    return out


# --------------------------------------------------------------------------- reporting / checking
def check_links(boms: dict[str, dict]) -> list[str]:
    by_serial = {(b["serialNumber"], b["version"]): (n, b) for n, b in boms.items()}
    serials = {b["serialNumber"] for b in boms.values()}
    problems = []

    def visit(obj, where):
        if isinstance(obj, dict):
            for v in obj.values():
                visit(v, where)
        elif isinstance(obj, list):
            for v in obj:
                visit(v, where)
        elif isinstance(obj, str) and obj.startswith("urn:cdx:"):
            try:
                serial, ver, ref = cdx.parse_bom_link(obj)
            except ValueError:
                problems.append(f"{where}: malformed BOM-Link {obj}")
                return
            if serial not in serials:
                return  # points outside the checked set
            tgt = by_serial.get((serial, ver))
            if not tgt:
                problems.append(f"{where}: {obj} -> version {ver} not in checked set (stale link?)")
            elif ref and not cdx.find_ref(tgt[1], ref) and ref != tgt[1]["metadata"].get("component", {}).get("bom-ref"):
                problems.append(f"{where}: {obj} -> bom-ref '{ref}' not found in {tgt[0]}")
    for n, b in boms.items():
        visit(b, n)
    return problems


def write_report(path: Path, files: dict[str, dict]) -> None:
    lines = ["# Open5GS BOM / VEX report", "", f"Generated by o5gbom {__version__} at {cdx.utcnow()}", "",
             "| File | Layer | Subject | Serial / version | Components | Services | Vulnerabilities |",
             "|---|---|---|---|---:|---:|---:|"]
    for fn, b in files.items():
        mc = b["metadata"].get("component", {})
        layer = cdx.get_prop(b["metadata"], "o5g:layer") or ""
        ncomp = sum(1 for _ in cdx.iter_components(b)) - (1 if mc else 0)
        lines.append(f"| `{fn}` | {layer} | {mc.get('name', '')} {mc.get('version', '')} | "
                     f"`{b['serialNumber'].split(':')[-1][:8]}…/{b['version']}` | {ncomp} | "
                     f"{sum(1 for _ in cdx.iter_services(b))} | {len(b.get('vulnerabilities', []))} |")
    for fn, b in files.items():
        vs = b.get("vulnerabilities") or []
        if not vs:
            continue
        cnt = Counter(v["analysis"]["state"] for v in vs)
        lines += ["", f"## {fn}", "", ", ".join(f"**{k}**: {n}" for k, n in sorted(cnt.items())), "",
                  "| ID | State | Justification | Severity | Affects | Detail |", "|---|---|---|---|---|---|"]
        order = {"exploitable": 0, "in_triage": 1, "not_affected": 2, "resolved": 3}
        for v in sorted(vs, key=lambda v: (order.get(v["analysis"]["state"], 9), v["id"])):
            sev = max((r.get("score", 0), r.get("severity", "")) for r in v.get("ratings", [{}]) or [{}])
            affects = ", ".join(sorted({a["ref"].split("#", 1)[-1] if "#" in a["ref"] else "(whole BOM)"
                                        for a in v.get("affects", [])}))
            det = v["analysis"].get("detail", "").replace("|", "/")
            lines.append(f"| {v['id']} | {v['analysis']['state']} | {v['analysis'].get('justification', '')} | "
                         f"{sev[1]} {sev[0] or ''} | {affects[:160]} | {det[:400]} |")
    path.write_text("\n".join(lines) + "\n")
    log(f"wrote {path}")


# --------------------------------------------------------------------------- commands
def cmd_all(args) -> int:
    outdir = Path(args.output)
    outdir.mkdir(parents=True, exist_ok=True)
    reg = _registry(args, outdir)
    cpe_map = cpemap.load_map(args.cpe_map)
    files: dict[str, dict] = {}
    tmp = Path(tempfile.mkdtemp(prefix="o5gbom-"))
    profile = profile_of(args)
    log(f"product: {profile.display}")
    try:
        src, webui = make_source(args, reg, cpe_map, profile)
        if webui:
            files["webui.cdx.json"] = webui
        files["source.cdx.json"] = src
        arts = make_artifacts(args, reg, src, cpe_map, tmp, profile)
        for name, b in arts:
            files[f"artifact-{name}.cdx.json"] = b
        dep = make_deployment(args, reg, src, [b for _, b in arts], profile)
        if dep:
            files["deployment.cdx.json"] = dep
        if not args.no_vex:
            vs = make_vuln_source(args)
            for name, b in make_vex(args, reg, src, arts, dep, vs, profile).items():
                files[f"{name}.cdx.json"] = b
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for fn, b in files.items():
        _write(b, outdir / fn, check=not args.no_validate)
    problems = check_links(files)
    for p in problems:
        log(f"LINK {p}")
    index = {"generator": f"o5gbom {__version__}", "generated": cdx.utcnow(),
             "boms": [{"file": fn, "layer": cdx.get_prop(b["metadata"], "o5g:layer"),
                       "serialNumber": b["serialNumber"], "version": b["version"],
                       "bomLink": cdx.link_to(b), "subject": b["metadata"].get("component", {}).get("name")}
                      for fn, b in files.items()]}
    (outdir / "index.json").write_text(json.dumps(index, indent=2) + "\n")
    write_report(outdir / "report.md", files)
    return 1 if problems and args.strict else 0


def cmd_source(args) -> int:
    out = Path(args.output)
    reg = _registry(args, out)
    src, webui = make_source(args, reg, cpemap.load_map(args.cpe_map), profile_of(args))
    if webui and args.webui_out:
        _write(webui, Path(args.webui_out))
    _write(src, out)
    return 0


def cmd_artifact(args) -> int:
    out = Path(args.output)
    reg = _registry(args, out)
    src = cdx.load_bom(args.source_bom) if args.source_bom else None
    tmp = Path(tempfile.mkdtemp(prefix="o5gbom-"))
    try:
        arts = make_artifacts(args, reg, src, cpemap.load_map(args.cpe_map), tmp, profile_of(args, src))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if len(arts) != 1:
        log("give exactly one of --deb (set) / --rootfs / --image / --image-ref")
        return 2
    _write(arts[0][1], out)
    return 0


def cmd_deployment(args) -> int:
    out = Path(args.output)
    reg = _registry(args, out)
    src = cdx.load_bom(args.source_bom) if args.source_bom else None
    arts = [cdx.load_bom(f) for f in args.artifact_bom or []]
    b = make_deployment(args, reg, src, arts, profile_of(args, src, *arts))
    _write(b, out)
    return 0


def cmd_vex(args) -> int:
    outdir = Path(args.output)
    outdir.mkdir(parents=True, exist_ok=True)
    reg = _registry(args, outdir)
    src = cdx.load_bom(args.source_bom)
    arts = [(Path(f).name.replace(".cdx.json", "").replace(".json", ""), cdx.load_bom(f)) for f in args.artifact_bom or []]
    dep = cdx.load_bom(args.deployment_bom) if args.deployment_bom else None
    out = make_vex(args, reg, src, arts, dep, make_vuln_source(args), profile_of(args, src))
    files = {}
    for name, b in out.items():
        _write(b, outdir / f"{name}.cdx.json")
        files[f"{name}.cdx.json"] = b
    write_report(outdir / "vex-report.md", files)
    return 0


def cmd_validate(args) -> int:
    boms, rc = {}, 0
    for f in args.files:
        b = cdx.load_bom(f)
        errs = cdx.validate(b)
        print(f"{f}: {'OK' if not errs else f'{len(errs)} schema error(s)'}")
        for e in errs[:20]:
            print(f"  - {e}")
        rc |= bool(errs)
        boms[Path(f).name] = b
    probs = check_links(boms)
    for p in probs:
        print(f"LINK {p}")
    print(f"BOM-Links: {'all resolvable' if not probs else f'{len(probs)} problem(s)'} within the given set")
    return 1 if rc or probs else 0


def cmd_nvd_fetch(args) -> int:
    c = nvd.NVDClient(args.nvd_api_key, cache_dir=args.nvd_cache, base_url=args.nvd_url, log=log)
    items = []
    if args.product:
        items += c.query(virtualMatchString=f"cpe:2.3:a:{args.product}")
    if args.keyword:
        items += c.query(keywordSearch=args.keyword)
    raw = {"format": "NVD_CVE", "version": "2.0", "vulnerabilities": []}
    seen = set()
    cf_dir = Path(args.nvd_cache) if args.nvd_cache else None
    # re-read the raw cached pages so the file keeps NVD's exact structure
    if cf_dir:
        for f in cf_dir.glob("*.json"):
            for it in json.loads(f.read_text()):
                cid = it.get("cve", {}).get("id")
                if cid in {v.id for v in items} and cid not in seen:
                    seen.add(cid)
                    raw["vulnerabilities"].append(it)
    raw["totalResults"] = len(raw["vulnerabilities"])
    Path(args.output).write_text(json.dumps(raw, indent=1))
    log(f"wrote {args.output} ({len(raw['vulnerabilities'])} CVEs, {c.requests_made} requests)")
    return 0


# --------------------------------------------------------------------------- argparse
def _add_artifact_opts(p, required=False):
    g = p.add_argument_group("artifact inputs")
    g.add_argument("--deb", nargs="+", metavar="FILE", help="Open5GS .deb packages (one artifact for the whole set)")
    g.add_argument("--rootfs", action="append", metavar="DIR", help="root filesystem with Open5GS installed (repeatable)")
    g.add_argument("--image", action="append", metavar="TAR|DIR", help="docker-save tarball or OCI layout (repeatable)")
    g.add_argument("--image-ref", action="append", metavar="REF", help="image reference exported with docker/podman save")
    g.add_argument("--resolve-root", metavar="DIR", help="extra root used to resolve libraries the artifact lacks "
                                                         "(e.g. / when scanning bare .deb files)")
    g.add_argument("--closure-only", action="store_true", help="only list packages in the Open5GS runtime closure")
    g.add_argument("--name", help="artifact name for the BOM metadata")


def _add_deploy_opts(p):
    g = p.add_argument_group("deployment inputs")
    g.add_argument("--config", nargs="+", metavar="PATH", help="Open5GS YAML config files or directories")
    g.add_argument("--fd-dir", nargs="+", metavar="DIR", help="freeDiameter config directories")
    g.add_argument("--policy", metavar="FILE", help="zone / trust policy (YAML or JSON)")
    g.add_argument("--include", help="comma list of instances/NFs that are deployed")
    g.add_argument("--exclude", help="comma list of instances/NFs that are NOT deployed")
    g.add_argument("--systemd-root", metavar="DIR", help="only count NFs whose systemd unit is enabled under DIR")
    g.add_argument("--service-artifact", action="append", metavar="NF=BOM", help="pin an NF/instance to an artifact SBOM")
    g.add_argument("--site", help="deployment / site name")


def _add_vuln_opts(p):
    g = p.add_argument_group("vulnerability data / VEX")
    g.add_argument("--nvd", action="store_true", help="query the NVD CVE API 2.0")
    g.add_argument("--nvd-api-key", metavar="KEY", help="NVD API key (or env NVD_API_KEY); raises the rate limit to 50/30s")
    g.add_argument("--no-nvd", action="store_true", help="ignore NVD_API_KEY from the environment")
    g.add_argument("--nvd-cache", metavar="DIR", default=str(Path.home() / ".cache" / "o5gbom" / "nvd"))
    g.add_argument("--nvd-cache-ttl", type=float, default=24, metavar="HOURS")
    g.add_argument("--nvd-url", default=nvd.NVD_URL, help="CVE API 2.0 endpoint (e.g. an internal mirror)")
    g.add_argument("--nvd-offline", action="store_true", help="use only cached NVD responses")
    g.add_argument("--cve-file", nargs="+", metavar="FILE", help="NVD 2.0 JSON files/directories (offline data)")
    g.add_argument("--no-resolved", action="store_true", help="omit 'resolved' (fixed-version) statements")
    g.add_argument("--trust-symbol-reachability", action="store_true",
                   help="mark 3rd-party CVEs not_affected/code_not_reachable when none of the named functions is imported")
    g.add_argument("--vex-all-packages", action="store_true", help="analyse all packages, not only the Open5GS runtime closure")
    g.add_argument("--no-keyword-search", action="store_true", help="only use CPE/OSV matches for first-party CVEs")
    g.add_argument("--osv", action="store_true", help="query the OSV API (Go modules, Go stdlib; recommended for free5GC)")
    g.add_argument("--osv-url", default=osv.OSV_URL, help="OSV API base URL (e.g. an internal mirror)")
    g.add_argument("--osv-file", nargs="+", metavar="FILE", help="offline OSV data: JSON files/dirs or an ecosystem all.zip")
    g.add_argument("--osv-cache", metavar="DIR", default=str(Path.home() / ".cache" / "o5gbom" / "osv"))


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="o5gbom", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"o5gbom {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--product", default="auto", choices=["auto", *products.PROFILES],
                       help="5G core product (default: detect from --src / input BOMs)")
        p.add_argument("--cpe-map", metavar="FILE", help="extra package->CPE mappings (JSON/YAML)")
        p.add_argument("--state", metavar="FILE", help="serial/version state file (default: next to output)")

    p = sub.add_parser("all", help="generate every layer + VEX + report")
    p.add_argument("--src", required=True, help="Open5GS or free5GC source tree")
    p.add_argument("--resolve-tags", action="store_true",
                   help="free5GC: map NF submodule commits to tags with 'git ls-remote' when the checkout has no tags")
    p.add_argument("--product-version", help="override the umbrella release version (e.g. v4.2.3)")
    p.add_argument("-o", "--output", required=True, help="output directory")
    p.add_argument("--no-webui", action="store_true")
    p.add_argument("--webui-dev", action="store_true", help="include npm devDependencies")
    p.add_argument("--no-vex", action="store_true")
    p.add_argument("--no-validate", action="store_true")
    p.add_argument("--strict", action="store_true", help="exit 1 if any BOM-Link does not resolve")
    common(p); _add_artifact_opts(p); _add_deploy_opts(p); _add_vuln_opts(p)
    p.set_defaults(func=cmd_all)

    p = sub.add_parser("source", help="source SBOM (+ WebUI SBOM)")
    p.add_argument("--src", required=True)
    p.add_argument("--resolve-tags", action="store_true",
                   help="free5GC: map NF submodule commits to tags with 'git ls-remote' when the checkout has no tags")
    p.add_argument("--product-version", help="override the umbrella release version (e.g. v4.2.3)")
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--webui-out")
    p.add_argument("--no-webui", action="store_true")
    p.add_argument("--webui-dev", action="store_true")
    common(p)
    p.set_defaults(func=cmd_source)

    p = sub.add_parser("artifact", help="artifact SBOM from .deb / rootfs / image")
    p.add_argument("--source-bom")
    p.add_argument("-o", "--output", required=True)
    common(p); _add_artifact_opts(p)
    p.set_defaults(func=cmd_artifact)

    p = sub.add_parser("deployment", help="deployment (services) BOM from Open5GS configs")
    p.add_argument("--source-bom")
    p.add_argument("--artifact-bom", nargs="+")
    p.add_argument("-o", "--output", required=True)
    common(p); _add_deploy_opts(p)
    p.set_defaults(func=cmd_deployment)

    p = sub.add_parser("vex", help="VEX for existing BOMs")
    p.add_argument("--source-bom", required=True)
    p.add_argument("--artifact-bom", nargs="+")
    p.add_argument("--deployment-bom")
    p.add_argument("-o", "--output", required=True, help="output directory")
    common(p); _add_vuln_opts(p)
    p.set_defaults(func=cmd_vex)

    p = sub.add_parser("validate", help="schema-validate BOMs and check BOM-Links between them")
    p.add_argument("files", nargs="+")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("nvd-fetch", help="download NVD data for offline use")
    p.add_argument("--product", help="vendor:product, e.g. open5gs:open5gs")
    p.add_argument("--keyword")
    p.add_argument("--nvd-api-key")
    p.add_argument("--nvd-cache", default=str(Path.home() / ".cache" / "o5gbom" / "nvd"))
    p.add_argument("--nvd-url", default=nvd.NVD_URL)
    p.add_argument("-o", "--output", required=True)
    p.set_defaults(func=cmd_nvd_fetch)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, RuntimeError, OSError, nvd.NVDError) as e:
        log(f"error: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
