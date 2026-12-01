"""End-to-end: synthetic Open5GS-shaped source tree + compiled fake NF binaries in a dpkg rootfs."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from o5gbom import cdx, cli

FIX = Path(__file__).parent / "fixtures" / "nvd-sample.json"
CC = shutil.which("cc") or shutil.which("gcc")

MESON = {
    "meson.build": "project('open5gs', 'c', version : '2.8.0', license : 'AGPL-3.0-or-later')\n",
    "lib/core/meson.build": "libcore = library('ogscore', install : true)\nlibcore_dep = declare_dependency(link_with : libcore)\n",
    "lib/sbi/meson.build": ("libnghttp2_dep = dependency('libnghttp2', version: '>=1.18.1')\n"
                            "libsbi = library('ogssbi', dependencies : [libcore_dep, libnghttp2_dep], install : true)\n"
                            "libsbi_dep = declare_dependency(link_with : libsbi, dependencies : [libcore_dep, libnghttp2_dep])\n"),
    "lib/pfcp/meson.build": ("libpfcp = library('ogspfcp', dependencies : libcore_dep, install : true)\n"
                             "libpfcp_dep = declare_dependency(link_with : libpfcp, dependencies : libcore_dep)\n"),
    "lib/third-party/cjson/meson.build": "libcjson = library('ogscjson', install : true)\n",
    "src/amf/meson.build": ("libamf = static_library('amf', dependencies : libsbi_dep)\n"
                            "libamf_dep = declare_dependency(link_with : libamf, dependencies : libsbi_dep)\n"
                            "executable('open5gs-amfd', dependencies : libamf_dep, install : true)\n"),
    "src/smf/meson.build": "executable('open5gs-smfd', dependencies : [libsbi_dep, libpfcp_dep], install : true)\n",
    "src/upf/meson.build": "executable('open5gs-upfd', dependencies : libpfcp_dep, install : true)\n",
    "src/mme/meson.build": "executable('open5gs-mmed', dependencies : libcore_dep, install : true)\n",
    "lib/third-party/cjson/cJSON.h": ("/*\n  Copyright (c) 2009-2017 Dave Gamble and cJSON contributors\n"
                                      "  Permission is hereby granted, free of charge, to any person\n*/\n"
                                      "#define CJSON_VERSION_MAJOR 1\n#define CJSON_VERSION_MINOR 7\n#define CJSON_VERSION_PATCH 15\n"),
}

C = {
    "core.c": "int ogs_core_init(void){return 0;}\n",
    "nghttp2.c": "int nghttp2_session_mem_recv(void){return 1;}\nint nghttp2_unused(void){return 2;}\n",
    "sbi.c": "int ogs_core_init(void); int nghttp2_session_mem_recv(void);\n"
             "int ogs_sbi_init(void){return ogs_core_init()+nghttp2_session_mem_recv();}\n",
    "pfcp.c": "int ogs_core_init(void); int ogs_pfcp_init(void){return ogs_core_init();}\n",
    "amf.c": "int ogs_sbi_init(void); int main(void){return ogs_sbi_init();}\n",
    "upf.c": "int ogs_pfcp_init(void); int main(void){return ogs_pfcp_init();}\n",
}

AMF_YAML = """
amf:
  sbi:
    server: [{address: 10.20.0.5, port: 7777}]
    client:
      nrf: [{uri: "http://10.20.0.10:7777"}]
  ngap:
    server: [{address: 10.10.0.5}]
"""
UPF_YAML = """
upf:
  pfcp:
    server: [{address: 10.20.1.7}]
  gtpu:
    server: [{address: 10.10.0.7}]
"""
POLICY = """
site: test-site
zones:
  ran: [10.10.0.0/16]
protected_zones: [host-local]
"""


def _sh(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    if not CC:
        pytest.skip("no C compiler")
    base = tmp_path_factory.mktemp("world")
    src = base / "src"
    for rel, text in MESON.items():
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_text(text)
    b = base / "build"
    b.mkdir()
    for n, t in C.items():
        (b / n).write_text(t)
    so = ["-shared", "-fPIC", "-nostdlib"]
    _sh(CC, *so, "-Wl,-soname,libogscore.so.2", "core.c", "-o", "libogscore.so.2", cwd=b)
    _sh(CC, *so, "-Wl,-soname,libnghttp2.so.14", "nghttp2.c", "-o", "libnghttp2.so.14", cwd=b)
    for n in ("ogscore", "nghttp2"):
        os.symlink(f"lib{n}.so.{'2' if n == 'ogscore' else '14'}", b / f"lib{n}.so")
    _sh(CC, *so, "-Wl,-soname,libogssbi.so.2", "sbi.c", "-o", "libogssbi.so.2", "-L.", "-logscore", "-lnghttp2", cwd=b)
    _sh(CC, *so, "-Wl,-soname,libogspfcp.so.2", "pfcp.c", "-o", "libogspfcp.so.2", "-L.", "-logscore", cwd=b)
    for n in ("ogssbi", "ogspfcp"):
        os.symlink(f"lib{n}.so.2", b / f"lib{n}.so")
    exe = ["-nostdlib", "-nostartfiles", "-Wl,-e,main", "-L.", "-Wl,-rpath-link,."]
    _sh(CC, *exe, "amf.c", "-o", "open5gs-amfd", "-logssbi", cwd=b)
    _sh(CC, *exe, "upf.c", "-o", "open5gs-upfd", "-logspfcp", cwd=b)

    root = base / "rootfs"
    libdir = "usr/lib/x86_64-linux-gnu"
    files = {
        "open5gs-common": [f"/{libdir}/libogscore.so.2", f"/{libdir}/libogssbi.so.2", f"/{libdir}/libogspfcp.so.2"],
        "open5gs-amf": ["/usr/bin/open5gs-amfd"],
        "open5gs-upf": ["/usr/bin/open5gs-upfd"],
        "libnghttp2-14": [f"/{libdir}/libnghttp2.so.14"],
    }
    for pkg, fl in files.items():
        for f in fl:
            (root / f.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(b / Path(f).name, root / f.lstrip("/"))
    (root / "etc").mkdir(exist_ok=True)
    (root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n')
    info = root / "var/lib/dpkg/info"
    info.mkdir(parents=True)
    status = []
    vers = {"libnghttp2-14": ("1.59.0-1ubuntu0.4", "nghttp2")}
    for pkg, fl in files.items():
        v, s = vers.get(pkg, ("2.8.0", "open5gs"))
        status.append(f"Package: {pkg}\nStatus: install ok installed\nArchitecture: amd64\nSource: {s}\nVersion: {v}\n"
                      f"Depends: {'libnghttp2-14' if pkg == 'open5gs-common' else 'open5gs-common'}\n")
        (info / f"{pkg}:amd64.list").write_text("\n".join(fl) + "\n")
    (root / "var/lib/dpkg/status").write_text("\n".join(status))

    cfg = base / "cfg"
    cfg.mkdir()
    (cfg / "amf.yaml").write_text(AMF_YAML)
    (cfg / "upf.yaml").write_text(UPF_YAML)
    (base / "policy.yaml").write_text(POLICY)
    out = base / "out"
    rc = cli.main(["all", "--src", str(src), "--rootfs", str(root), "--config", str(cfg),
                   "--policy", str(base / "policy.yaml"), "--cve-file", str(FIX), "-o", str(out), "--strict",
                   "--state", str(base / "state.json")])
    assert rc == 0
    return {p.name: json.loads(p.read_text()) for p in out.glob("*.cdx.json")}


def _vex(boms, name):
    return {v["id"]: v for v in boms[name].get("vulnerabilities", [])}


def test_all_valid_and_linked(world):
    for name, b in world.items():
        assert cdx.validate(b) == [], name
    assert cli.check_links({n: b for n, b in world.items()}) == []
    assert set(world) >= {"source.cdx.json", "artifact-rootfs.cdx.json", "deployment.cdx.json",
                          "vex-product.cdx.json", "vex-artifact-rootfs.cdx.json", "vex-deployment.cdx.json"}


def test_source_graph(world):
    src = world["source.cdx.json"]
    deps = {d["ref"]: set(d.get("dependsOn", [])) for d in src["dependencies"]}
    assert deps["o5g:nf:amf"] == {"o5g:lib:ogssbi"}                 # transitive reduction, static lib folded
    assert "ext:pkgconfig:libnghttp2" in deps["o5g:lib:ogssbi"]
    cj = next(c for c in cdx.iter_components(src) if c["name"] == "cJSON")
    assert cj["version"] == "1.7.15" and cj["cpe"].startswith("cpe:2.3:a:cjson_project:cjson:1.7.15")


def test_artifact_links_and_symbols(world):
    art, src = world["artifact-rootfs.cdx.json"], world["source.cdx.json"]
    amf = next(c for c in cdx.iter_components(art) if c["name"] == "open5gs-amfd")
    link = amf["externalReferences"][0]["url"]
    assert link == cdx.link_to(src, "o5g:nf:amf")
    ng = next(c for c in art["components"] if c["name"] == "libnghttp2-14")
    assert cdx.get_props(ng, "o5g:imported-symbol") == ["nghttp2_session_mem_recv"]
    assert cdx.get_props(ng, "o5g:used-by-nf") == ["amf"]


def test_vex_layers(world):
    p = _vex(world, "vex-product.cdx.json")
    a = _vex(world, "vex-artifact-rootfs.cdx.json")
    d = _vex(world, "vex-deployment.cdx.json")
    assert p["CVE-2025-8804"]["analysis"]["state"] == "resolved"
    assert p["O5GBOM-TEST-0001"]["analysis"]["state"] == "exploitable"
    assert p["O5GBOM-TEST-0103"]["analysis"]["state"] == "exploitable"           # vendored cJSON 1.7.15
    assert a["O5GBOM-TEST-0003"]["analysis"]["justification"] == "code_not_present"  # mme not shipped
    assert a["O5GBOM-TEST-0001"]["analysis"]["state"] == "exploitable"
    ng = a["O5GBOM-TEST-0101"]["analysis"]
    assert ng["state"] == "in_triage" and "nghttp2_session_mem_recv" in ng["detail"]
    assert d["O5GBOM-TEST-0001"]["analysis"]["state"] == "exploitable"             # NGAP in RAN zone
    assert "[ran]" in d["O5GBOM-TEST-0001"]["analysis"]["detail"]
    assert d["O5GBOM-TEST-0004"]["analysis"]["justification"] == "requires_configuration"  # smf not deployed


def test_deployment_services(world):
    dep = world["deployment.cdx.json"]
    svcs = {s["bom-ref"]: s for s in dep["services"]}
    amf = svcs["svc:amf"]
    assert amf["x-trust-boundary"] is True and amf["authenticated"] is False
    assert "sctp://10.10.0.5:38412" in amf["endpoints"]
    assert any(er["comment"].startswith("implemented by") for er in amf["externalReferences"])
    assert "svc:ext:sbi:nrf:10.20.0.10" in svcs                               # NRF not deployed -> external peer
