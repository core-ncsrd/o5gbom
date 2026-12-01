"""free5GC: unit tests for the Go/OSV foundations + an end-to-end run on a miniature free5GC tree
(nested git repos with tags as submodules, Go binaries with genuine build info, gtp5g.ko, configs)."""
import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

import gofake
from o5gbom import cdx, cli, gobin, gomod, jslock, nvd, osv, products
from o5gbom.versions import osv_range_affected, semver_compare

FIX = Path(__file__).parent / "fixtures"


# ------------------------------------------------------------------ units
def test_semver_pseudo_versions():
    assert semver_compare("1.2.5-0.20260527003827-02dc71b4d94f", "1.2.4") > 0
    assert semver_compare("1.2.5-0.20260527003827-02dc71b4d94f", "1.2.5") < 0
    ev = [{"introduced": "0"}, {"fixed": "1.4.3-0.20260306074636-52e9386401ce"}]
    assert osv_range_affected("v1.4.2", [{"type": "SEMVER", "events": ev}])
    assert not osv_range_affected("v1.4.5", [{"type": "SEMVER", "events": ev}])


def test_gomod_parse():
    gm = gomod.parse_gomod('module github.com/free5gc/amf\n\ngo 1.26.2\n\nrequire (\n\tgithub.com/free5gc/nas v1.2.3\n'
                           '\tgithub.com/x/y v0.1.0 // indirect\n)\n\nreplace github.com/x/y => github.com/z/y v0.2.0\n')
    assert gm.module == "github.com/free5gc/amf" and gm.go == "1.26.2"
    assert [(r.path, r.indirect) for r in gm.requires] == [("github.com/free5gc/nas", False), ("github.com/x/y", True)]
    assert gm.effective(gm.requires[1]) == ("github.com/z/y", "v0.2.0", True)
    assert gomod.golang_purl("github.com/urfave/cli/v2", "v2.27.7") == "pkg:golang/github.com/urfave/cli/v2@v2.27.7"


def test_yarn_berry(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"name": "mui", "dependencies": {"a": "^1.0.0"},
                                                       "devDependencies": {"d": "^1.0.0"}}))
    (tmp_path / "yarn.lock").write_text(
        '__metadata:\n  version: 8\n  cacheKey: 10c0\n\n'
        '"a@npm:^1.0.0":\n  version: 1.2.0\n  resolution: "a@npm:1.2.0"\n  dependencies:\n    b: "npm:~2.0.0"\n'
        '  checksum: 10c0/' + "ab" * 64 + '\n  languageName: node\n  linkType: hard\n\n'
        '"b@npm:~2.0.0":\n  version: 2.0.1\n  resolution: "b@npm:2.0.1"\n  languageName: node\n  linkType: hard\n\n'
        '"d@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "d@npm:1.0.0"\n  languageName: node\n  linkType: hard\n\n'
        '"mui@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "mui@workspace:."\n  languageName: unknown\n  linkType: soft\n')
    b = jslock.build_js_sbom(tmp_path, app_ref="o5g:webui", app_name="ui", version="1")
    names = {(c["name"], c["version"]) for c in b["components"]}
    assert names == {("a", "1.2.0"), ("b", "2.0.1")}                       # dev dep excluded
    a = next(c for c in b["components"] if c["name"] == "a")
    assert a["hashes"][0]["alg"] == "SHA-512"


def test_merge_by_alias():
    n = nvd.Vuln(id="CVE-1", description="nvd text")
    o = osv.to_vuln({"id": "GO-1", "aliases": ["CVE-1", "GHSA-x"], "details": "osv",
                     "affected": [{"package": {"ecosystem": "Go", "name": "m"}, "ranges": []}]})
    only = osv.to_vuln({"id": "GO-2", "aliases": ["GHSA-y"], "details": "osv2", "affected": []})
    out = {v.id: v for v in nvd.merge_by_alias([n], [o, only])}
    assert set(out) == {"CVE-1", "GHSA-y"}
    assert out["CVE-1"].osv_affected and {"GO-1", "GHSA-x"} <= set(out["CVE-1"].aliases)
    assert "GO-2" in out["GHSA-y"].aliases


class OSVMock(BaseHTTPRequestHandler):
    recs: dict = {}
    calls: list = []

    def log_message(self, *a):
        pass

    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).calls.append(("batch", len(body["queries"])))
        res = []
        for q in body["queries"]:
            name, ver = q["package"]["name"], q["version"]
            ids = [r["id"] for r in self.recs.values()
                   if osv.affected_for(osv.to_vuln(r), "Go", name, ver.lstrip("v"))]
            if len(ids) > 1 and "page_token" not in q:   # exercise pagination
                res.append({"vulns": [{"id": ids[0]}], "next_page_token": "p2"})
            elif "page_token" in q:
                res.append({"vulns": [{"id": i} for i in ids[1:]]})
            else:
                res.append({"vulns": [{"id": i} for i in ids]})
        self._send({"results": res})

    def do_GET(self):
        vid = self.path.rsplit("/", 1)[-1]
        type(self).calls.append(("get", vid))
        if vid in self.recs:
            self._send(self.recs[vid])
        else:
            self.send_response(404)
            self.end_headers()


def test_osv_client(tmp_path):
    OSVMock.recs = {r["id"]: r for r in json.loads((FIX / "osv-free5gc.json").read_text())}
    OSVMock.calls = []
    srv = HTTPServer(("127.0.0.1", 0), OSVMock)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = osv.OSVClient(base_url=f"http://127.0.0.1:{srv.server_port}", cache_dir=tmp_path)
        vs = nvd.VulnSource(osv_client=c)
        got = {v.id for v in vs.go_vulns([("github.com/free5gc/smf", "v1.4.3"), ("stdlib", "1.24.7"),
                                         ("github.com/free5gc/pcf", "v1.4.5")])}
        assert got == {"GO-TEST-F001", "GO-TEST-F004"}
        n = len(OSVMock.calls)
        vs2 = nvd.VulnSource(osv_client=osv.OSVClient(base_url="http://127.0.0.1:1", cache_dir=tmp_path, offline=True))
        assert {v.id for v in vs2.go_vulns([("github.com/free5gc/smf", "v1.4.3"), ("stdlib", "1.24.7"),
                                            ("github.com/free5gc/pcf", "v1.4.5")])} == got
        assert len(OSVMock.calls) == n                                    # served from cache
    finally:
        srv.shutdown()


# ------------------------------------------------------------------ end to end
NF_REQS = {
    "amf": [("github.com/free5gc/nas", "v1.2.3"), ("github.com/free5gc/openapi", "v1.2.5-0.20260527003827-02dc71b4d94f"),
            ("github.com/free5gc/util", "v1.3.2"), ("github.com/gin-gonic/gin", "v1.10.0")],
    "smf": [("github.com/free5gc/pfcp", "v1.1.2"), ("github.com/free5gc/openapi", "v1.2.4"),
            ("github.com/free5gc/util", "v1.3.2")],
    "upf": [("github.com/free5gc/go-gtp5gnl", "v1.6.2"), ("github.com/free5gc/util", "v1.3.2")],
    "nrf": [("github.com/free5gc/openapi", "v1.2.4"), ("github.com/free5gc/util", "v1.3.2")],
    "pcf": [("github.com/free5gc/openapi", "v1.2.4"), ("github.com/free5gc/util", "v1.3.2")],
    "n3iwf": [("github.com/free5gc/ngap", "v1.1.3"), ("github.com/free5gc/util", "v1.3.2")],
    "webconsole": [("github.com/free5gc/smf", "v1.4.3"), ("github.com/free5gc/openapi", "v1.2.4"),
                   ("github.com/free5gc/util", "v1.3.2")],
}
NF_TAG = {"amf": "v1.4.5", "smf": "v1.4.5", "upf": "v1.2.12", "nrf": "v1.4.5", "pcf": "v1.4.5", "n3iwf": "v1.3.5", "webconsole": "v1.4.5"}
CFG = {
    "amfcfg.yaml": "info: {version: 1.0.9, description: AMF initial local configuration}\nconfiguration:\n"
                   "  ngapIpList: [10.10.0.18]\n  ngapPort: 38412\n  sbi: {scheme: http, registerIPv4: 10.20.0.18, "
                   "bindingIPv4: 10.20.0.18, port: 8000}\n  nrfUri: http://10.20.0.10:8000\n",
    "smfcfg.yaml": "info: {description: SMF initial local configuration}\nconfiguration:\n  sbi: {scheme: http, bindingIPv4: 127.0.0.2, port: 8000}\n"
                   "  nrfUri: http://10.20.0.10:8000\n  pfcp: {nodeID: 127.0.0.1, listenAddr: 127.0.0.1}\n"
                   "  userplaneInformation:\n    upNodes:\n      gNB1: {type: AN}\n      UPF: {type: UPF, nodeID: 10.20.1.8, addr: 10.20.1.8}\n",
    "upfcfg.yaml": "version: 1.0.3\ndescription: UPF initial local configuration\npfcp: {addr: 10.20.1.8, nodeID: 10.20.1.8}\n"
                   "gtpu:\n  forwarder: gtp5g\n  ifList: [{addr: 10.10.0.8, type: N3}]\ndnnList: [{dnn: internet, cidr: 10.60.0.0/16}]\n",
    "nrfcfg.yaml": "info: {description: NRF initial local configuration}\nconfiguration:\n  MongoDBUrl: mongodb://127.0.0.1:27017\n"
                   "  sbi: {scheme: https, bindingIPv4: 10.20.0.10, port: 8000, oauth: true}\n",
    "webuicfg.yaml": "info: {description: WebUI initial local configuration}\nconfiguration:\n  mongodb: {name: free5gc, url: mongodb://localhost:27017}\n"
                     "  webServer: {scheme: http, ipv4Address: 10.99.0.5, port: 5000}\n",
    "upfcfg.test.yaml": "pfcp: {addr: 1.2.3.4}\n",
}
POLICY = "site: t\nzones:\n  ran: [10.10.0.0/16]\n  core-sbi: [10.20.0.0/24]\n  core-n4: [10.20.1.0/24]\n  oam: [10.99.0.0/24]\n" \
         "protected_zones: [host-local]\n"


def _git(cwd, *a):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=cwd, check=True, capture_output=True)


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    if not gofake.have_go():
        pytest.skip("Go toolchain not available")
    base = tmp_path_factory.mktemp("f5")
    src = base / "free5gc"
    commits = {}
    gitmodules = []
    for nf, reqs in NF_REQS.items():
        rel = "webconsole" if nf == "webconsole" else f"NFs/{nf}"
        d = src / rel
        d.mkdir(parents=True)
        mod = "github.com/free5gc/go-upf" if nf == "upf" else f"github.com/free5gc/{nf}"
        (d / "go.mod").write_text(f"module {mod}\n\ngo 1.26.2\n\nrequire (\n" +
                                  "".join(f"\t{p} {v}\n" for p, v in reqs) + ")\n")
        _git(d, "init", "-q")
        _git(d, "add", ".")
        _git(d, "commit", "-q", "-m", "x")
        _git(d, "tag", NF_TAG[nf])
        commits[nf] = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d, capture_output=True, text=True).stdout.strip()
        gitmodules.append(f'[submodule "{rel}"]\n\tpath = {rel}\n\turl = https://github.com/free5gc/{mod.rsplit("/", 1)[-1]}.git\n')
    (src / ".gitmodules").write_text("".join(gitmodules))
    (src / "LICENSE").write_text("Apache License\nVersion 2.0\n")
    _git(src, "init", "-q")
    _git(src, "add", ".")
    _git(src, "commit", "-q", "-m", "umbrella")
    _git(src, "tag", "v4.2.3")

    root = base / "rootfs"
    proxy, work = base / "goproxy", base / "gowork"
    for nf, reqs in NF_REQS.items():
        mod = "github.com/free5gc/go-upf" if nf == "upf" else f"github.com/free5gc/{nf}"
        lf = (f"-X github.com/free5gc/util/version.VERSION=v4.2.3 "
              f"-X github.com/free5gc/util/version.COMMIT_HASH={commits[nf][:8]}")
        gofake.build_binary(proxy, work, mod, reqs, root / "free5gc" / "bin" / nf, lf)
    gofake.build_kmod(root / "lib/modules/6.8.0-45-generic/updates/gtp5g.ko", "0.9.14")
    (root / "etc").mkdir(parents=True, exist_ok=True)
    (root / "etc/os-release").write_text("ID=alpine\nVERSION_ID=3.21.3\n")
    cfg = base / "cfg"
    cfg.mkdir()
    for n, t in CFG.items():
        (cfg / n).write_text(t)
    (base / "policy.yaml").write_text(POLICY)
    out = base / "out"
    rc = cli.main(["all", "--src", str(src), "--rootfs", str(root), "--config", str(cfg), "--policy", str(base / "policy.yaml"),
                   "--exclude", "n3iwf", "--cve-file", str(FIX / "nvd-free5gc.json"), "--osv-file", str(FIX / "osv-free5gc.json"),
                   "-o", str(out), "--strict", "--state", str(base / "state.json")])
    assert rc == 0
    return {p.name: json.loads(p.read_text()) for p in out.glob("*.cdx.json")}


def _vex(w, name):
    out = {}
    for v in w[name].get("vulnerabilities", []):
        out.setdefault(v["id"], []).append(v)
    return out


def test_detect_and_validate(world):
    assert products.from_bom(world["source.cdx.json"]).key == "free5gc"
    for n, b in world.items():
        assert cdx.validate(b) == [], n
    assert cli.check_links(world) == []


def test_source_versions(world):
    src = world["source.cdx.json"]
    nfs = {cdx.get_prop(c, "o5g:nf"): c for c in src["components"] if cdx.get_prop(c, "o5g:nf")}
    assert nfs["amf"]["version"] == "v1.4.5" and nfs["upf"]["version"] == "v1.2.12"
    assert nfs["amf"]["purl"] == "pkg:golang/github.com/free5gc/amf@v1.4.5"
    assert src["metadata"]["component"]["version"] == "4.2.3"
    oa = {c["version"]: cdx.get_props(c, "o5g:required-by-direct") for c in src["components"]
          if c["name"] == "github.com/free5gc/openapi"}
    assert oa["v1.2.5-0.20260527003827-02dc71b4d94f"] == ["amf"]


def test_artifact_buildinfo(world):
    art = world["artifact-rootfs.cdx.json"]
    bins = {c["name"]: c for c in cdx.iter_components(art) if c["type"] == "application" and cdx.get_prop(c, "o5g:nf")}
    assert set(bins) == set(NF_REQS)
    assert bins["amf"]["version"] == "v1.4.5" and "matched source commit" in cdx.get_prop(bins["amf"], "o5g:version-basis")
    assert cdx.get_prop(bins["amf"], "o5g:free5gc-version") == "v4.2.3"
    smf_mod = next(c for c in art["components"] if c["name"] == "github.com/free5gc/smf")
    assert smf_mod["version"] == "v1.4.3" and cdx.get_props(smf_mod, "o5g:used-by-nf") == ["webconsole"]
    kmod = next(c for c in art["components"] if c["name"] == "gtp5g")
    assert kmod["version"] == "0.9.14" and kmod["type"] == "device-driver"
    assert any(c["name"] == "stdlib" for c in art["components"])


def test_vex(world):
    p, a, d = (_vex(world, n) for n in ("vex-product.cdx.json", "vex-artifact-rootfs.cdx.json", "vex-deployment.cdx.json"))
    assert p["CVE-2025-60632"][0]["analysis"]["state"] == "resolved"                # pcf fixed 1.4.0 (OSV alias merge)
    assert p["CVE-2025-69248"][0]["analysis"]["state"] == "resolved"                # amf <= 1.4.1
    assert "GO-2025-4164" in {r["id"] for r in p["CVE-2025-60632"][0]["references"]}
    f1 = a["GO-TEST-F001"][0]
    assert f1["analysis"]["state"] == "exploitable" and "NF(s): webconsole" in f1["analysis"]["detail"]
    assert "GO-TEST-F002" in a and all("amf" not in x["ref"] for x in a["GO-TEST-F002"][0]["affects"])
    assert a["O5GBOM-TEST-F007"][0]["analysis"]["state"] == "exploitable"            # gtp5g.ko 0.9.14
    assert a["GO-TEST-F004"][0]["analysis"]["state"] == "exploitable"                # stdlib (artifact only)
    assert "GO-TEST-F004" not in p
    assert d["O5GBOM-TEST-F003"][0]["analysis"]["justification"] == "requires_configuration"   # n3iwf excluded
    upf = [x for x in d["O5GBOM-TEST-F007"] if x["analysis"]["state"] == "exploitable"]
    assert upf and "[ran]" in upf[0]["analysis"]["detail"]


def test_deployment(world):
    dep = world["deployment.cdx.json"]
    s = {x["bom-ref"]: x for x in dep["services"]}
    assert "svc:upf" in s and "svc:upfcfg.test" not in s and "svc:n3iwf" not in s
    assert s["svc:amf"]["authenticated"] is False     # NGAP is never authenticated
    assert "oauth" in json.dumps(s["svc:nrf"]["properties"]).lower()
    deps = {x["ref"]: set(x.get("dependsOn", [])) for x in dep["dependencies"]}
    assert {"svc:nrf", "svc:upf"} <= deps["svc:smf"]


def test_buildinfo_and_kmod_direct(world, tmp_path):
    root = Path(next(iter(world["artifact-rootfs.cdx.json"]["metadata"]["component"]["name"].split())))
    bi = gobin.read_buildinfo(root / "free5gc" / "bin" / "smf")
    assert bi.main.path == "github.com/free5gc/smf" and bi.ldflags_x["github.com/free5gc/util/version.VERSION"] == "v4.2.3"
    assert {d.path for d in bi.deps} >= {"github.com/free5gc/pfcp", "github.com/free5gc/util"}
    info = gobin.read_kmod_info(root / "lib/modules/6.8.0-45-generic/updates/gtp5g.ko")
    assert info["version"] == "0.9.14"
