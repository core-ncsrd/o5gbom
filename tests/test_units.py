import sys
from pathlib import Path

import pytest

from o5gbom import cdx, elf, meson, nf, versions
from o5gbom.deployment import zone_for, load_policy


# ------------------------------------------------------------------ versions
@pytest.mark.parametrize("a,b,exp", [
    ("2.7.5", "2.7.6", -1), ("2.8.0", "2.8", 0), ("2.10.0", "2.9.9", 1), ("1.0.0rc1", "1.0.0", -1),
    ("1.59.0", "1.57.0", 1), ("r1.5.0", "1.5.0", 1),
])
def test_compare(a, b, exp):
    assert versions.compare(a, b) == exp


def test_upstream_version():
    assert versions.upstream_version("1:2.66-5ubuntu2.4") == "2.66"
    assert versions.upstream_version("1.59.0-1ubuntu0.4") == "1.59.0"
    assert versions.upstream_version("2.6.10+dfsg-0ubuntu0.24.04.1") == "2.6.10"
    assert versions.upstream_version("2.8.0") == "2.8.0"
    assert versions.has_distro_revision("1.59.0-1ubuntu0.4")
    assert not versions.has_distro_revision("2.8.0")


def test_cpe_ranges():
    m = {"criteria": "cpe:2.3:a:open5gs:open5gs:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.7.6"}
    assert versions.match_cpe_range("2.7.5", m) is True
    assert versions.match_cpe_range("2.7.6", m) is False
    exact = {"criteria": "cpe:2.3:a:cjson_project:cjson:1.7.15:*:*:*:*:*:*:*"}
    assert versions.match_cpe_range("1.7.15", exact) is True
    assert versions.match_cpe_range("1.7.16", exact) is False
    assert versions.match_cpe_range("1.0", {"criteria": "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"}) is None


@pytest.mark.parametrize("text,exp", [
    ("A vulnerability in Open5GS up to 2.7.5.", ("le", "2.7.5")),
    ("Versions of Open5GS 2.7.6 and earlier contain", ("le", "2.7.6")),
    ("Open5GS before 2.9.0 mishandles", ("lt", "2.9.0")),
    ("Upgrading to version 2.7.6 is able to address this issue.", ("lt", "2.7.6")),
    ("no version here", None),
])
def test_range_from_text(text, exp):
    assert versions.range_from_text(text) == exp


# ------------------------------------------------------------------ BOM-Link / registry
def test_bom_link_roundtrip():
    link = cdx.bom_link("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", 3, "o5g:elf:/usr/bin/open5gs-amfd")
    assert link == "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/3#o5g:elf:/usr/bin/open5gs-amfd"
    s, v, r = cdx.parse_bom_link(link)
    assert (s, v, r) == ("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", 3, "o5g:elf:/usr/bin/open5gs-amfd")
    with pytest.raises(ValueError):
        cdx.parse_bom_link("urn:cdx:nope")


def test_registry_versions(tmp_path):
    reg = cdx.Registry(tmp_path / "state.json")
    b = cdx.new_bom({"type": "application", "name": "x", "bom-ref": "x"})
    reg.assign("k", b)
    assert b["version"] == 1
    serial = b["serialNumber"]
    b2 = cdx.new_bom({"type": "application", "name": "x", "bom-ref": "x"})
    cdx.Registry(tmp_path / "state.json").assign("k", b2)
    assert (b2["serialNumber"], b2["version"]) == (serial, 1)          # same content -> same version
    b3 = cdx.new_bom({"type": "application", "name": "x", "bom-ref": "x", "description": "changed"})
    cdx.Registry(tmp_path / "state.json").assign("k", b3)
    assert (b3["serialNumber"], b3["version"]) == (serial, 2)          # changed content -> bumped
    b4 = cdx.new_bom({"type": "application", "name": "x", "bom-ref": "x", "version": "2"})
    cdx.Registry(tmp_path / "state.json").assign("k", b4)
    assert b4["serialNumber"] != serial                                # different subject -> own serial


def test_self_links_rewritten():
    b = cdx.new_bom({"type": "platform", "name": "d", "bom-ref": "d"})
    b["services"] = [{"bom-ref": "svc:a", "name": "a", "data": [{"flow": "inbound", "classification": "x",
                                                                   "source": [cdx.self_link("svc:b")]}]}]
    cdx.Registry(None).assign("d", b)
    src = b["services"][0]["data"][0]["source"][0]
    assert src == cdx.link_to(b, "svc:b")


# ------------------------------------------------------------------ meson
MESON = """
project('demo', 'c', version : '1.2.3', license : 'AGPL-3.0-or-later')
yaml_dep = dependency('yaml-0.1')
libcore = library('ogscore', sources : files('a.c'), dependencies : [yaml_dep], install : true)
libcore_dep = declare_dependency(link_with : libcore, dependencies : yaml_dep)
if get_option('x')
    libx_dep = dependency('libx', required : false, version : '>=1.0')
else
    libx_dep = cc.find_library('x2', required : false)
endif
fd_proj = subproject('freeDiameter')
libfd_dep = fd_proj.get_variable('libfdcore_dep')
libsbi = library('ogssbi',
    sources : files('''
        b.c  # a comment-looking string
    '''.split()),
    dependencies : [libcore_dep, libx_dep, libfd_dep])
libsbi_dep = declare_dependency(link_with : libsbi, dependencies : [libcore_dep])
executable('open5gs-amfd', sources : ['m.c'], dependencies : libsbi_dep, install : true)
"""


def test_meson_parser(tmp_path):
    (tmp_path / "meson.build").write_text(MESON)
    p = meson.parse_project(tmp_path)
    assert (p.name, p.version, p.license) == ("demo", "1.2.3", "AGPL-3.0-or-later")
    assert not p.errors
    internal, external = p.target_deps(".:open5gs-amfd")
    assert internal == {".:ogssbi", ".:ogscore"}
    assert {e.key for e in external} == {"pkgconfig:yaml-0.1"}     # link_with does not propagate
    _, sbi_ext = p.target_deps(".:ogssbi")
    keys = {e.key for e in sbi_ext}
    assert {"pkgconfig:yaml-0.1", "pkgconfig:libx", "library:x2", "subproject:freeDiameter"} <= keys
    libx = next(e for e in sbi_ext if e.name == "libx")
    assert libx.constraint == ">=1.0" and libx.required is False


def test_meson_tolerates_garbage(tmp_path):
    (tmp_path / "meson.build").write_text("project('p', 'c', version: '0.1')\nfoo = = bar\nlib = library('ok')\n")
    p = meson.parse_project(tmp_path)
    assert p.errors and ".:ok" in p.targets


# ------------------------------------------------------------------ nf / text heuristics
def test_text_heuristics():
    t = "Affected is the function sgwc_s5c_handle_create_session_response of the file src/sgwc/s5c-handler.c (GTPv2-C)."
    assert nf.source_paths_in_text(t) == ["src/sgwc/s5c-handler.c"]
    assert "gtpc" in nf.interfaces_in_text(t)
    assert nf.nfs_in_text("component AMF/MME and PCRF") == {"amf", "mme", "pcrf"}


def test_zones():
    pol = load_policy(None)
    pol["zones"] = {"ran": ["10.10.0.0/16"]}
    assert zone_for("10.10.3.4", "ngap", pol) == "ran"
    assert zone_for("127.0.0.5", "ngap", pol) == "host-local"
    assert zone_for("localhost", "db", pol) == "host-local"
    assert zone_for("amf.example", "sbi", pol) == "core-sbi"


# ------------------------------------------------------------------ elf
def test_elf_parses_python_interpreter():
    exe = Path(sys.executable).resolve()
    if not elf.is_elf(exe):
        pytest.skip("interpreter is not an ELF binary")
    info = elf.parse(exe)
    assert info is not None and info.is_executable
    assert info.needed or info.etype == 2   # static binaries have no DT_NEEDED
