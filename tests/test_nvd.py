"""NVD client against a local mock of the CVE API 2.0 (paging, rate limiting, retries, cache)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from o5gbom import nvd

FIX = Path(__file__).parent / "fixtures" / "nvd-sample.json"


class Mock(BaseHTTPRequestHandler):
    calls: list = []
    fail_first: int = 0
    items: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
        type(self).calls.append((q, self.headers.get("apiKey")))
        if type(self).fail_first > 0:
            type(self).fail_first -= 1
            self.send_response(403)
            self.send_header("Retry-After", "1")
            self.end_headers()
            return
        vm = q.get("virtualMatchString", "")
        kw = q.get("keywordSearch", "")
        sel = [i for i in self.items if
               (vm and any(m["criteria"].startswith(vm) for c in i["cve"]["configurations"]
                           for n in c["nodes"] for m in n["cpeMatch"])) or
               (kw and kw.lower() in i["cve"]["descriptions"][0]["value"].lower())]
        start, per = int(q.get("startIndex", 0)), min(int(q.get("resultsPerPage", 2000)), 2)   # force paging
        body = {"resultsPerPage": len(sel[start:start + per]), "startIndex": start, "totalResults": len(sel),
                "format": "NVD_CVE", "version": "2.0", "vulnerabilities": sel[start:start + per]}
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture()
def server():
    Mock.items = json.loads(FIX.read_text())["vulnerabilities"]
    Mock.calls = []
    Mock.fail_first = 0
    srv = HTTPServer(("127.0.0.1", 0), Mock)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}/rest/json/cves/2.0"
    srv.shutdown()


class FakeClock:
    def __init__(self):
        self.t = 0.0
        self.slept = []

    def clock(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


def test_paging_cache_and_key(server, tmp_path):
    fc = FakeClock()
    c = nvd.NVDClient("KEY123", base_url=server, cache_dir=tmp_path, sleep=fc.sleep, clock=fc.clock)
    vs = c.by_product("open5gs:open5gs")
    ids = {v.id for v in vs}
    assert {"CVE-2025-8804", "O5GBOM-TEST-0001", "O5GBOM-TEST-0002"} <= ids
    assert all(k == "KEY123" for _, k in Mock.calls)
    n = len(Mock.calls)
    assert n >= 2                                          # paged
    assert {v.id for v in c.by_product("open5gs:open5gs")} == ids
    assert len(Mock.calls) == n                            # served from cache
    off = nvd.NVDClient(None, base_url=server, cache_dir=tmp_path, offline=True)
    assert {v.id for v in off.by_product("open5gs:open5gs")} == ids
    with pytest.raises(nvd.NVDError):
        off.by_keyword("never-fetched")


def test_rate_limit_without_key(server):
    fc = FakeClock()
    c = nvd.NVDClient(None, base_url=server, sleep=fc.sleep, clock=fc.clock)
    for i in range(7):
        c.query(cveId=f"CVE-0000-{i}")
    assert c.limit == 5
    assert fc.slept and fc.slept[0] >= 29                  # 6th request had to wait for the 30 s window


def test_retry_on_403(server):
    fc = FakeClock()
    Mock.fail_first = 2
    c = nvd.NVDClient("k", base_url=server, sleep=fc.sleep, clock=fc.clock)
    vs = c.by_keyword("open5gs")
    assert vs and 1.0 in fc.slept                          # honoured Retry-After


def test_parse_ratings_and_cwes():
    vs = nvd.load_cve_files([FIX])
    v = vs["CVE-2025-8804"]
    assert v.cwes == [617]
    assert v.ratings[0]["method"] == "CVSSv31" and v.ratings[0]["severity"] == "high"
    assert v.matches_product("open5gs:open5gs")


def test_cli_nvd_fetch_and_vex(server, tmp_path, monkeypatch):
    from o5gbom import cli
    out = tmp_path / "nvd.json"
    assert cli.main(["nvd-fetch", "--product", "open5gs:open5gs", "--nvd-url", server,
                     "--nvd-cache", str(tmp_path / "c"), "-o", str(out)]) == 0
    ids = {v.id for v in nvd.load_cve_files([out]).values()}
    assert "CVE-2025-8804" in ids and "CVE-2023-44487" not in ids
