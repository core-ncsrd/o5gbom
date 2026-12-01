"""Go build information from ELF binaries (what ``go version -m`` prints), without a Go toolchain,
plus ``.modinfo`` from Linux kernel modules (e.g. gtp5g.ko).
"""
from __future__ import annotations

import lzma
import mmap
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

MAGIC = b"\xff Go buildinf:"


@dataclass
class GoDep:
    path: str
    version: str
    sum: str = ""
    replace_path: str | None = None
    replace_version: str | None = None


@dataclass
class GoBuildInfo:
    go_version: str = ""
    path: str = ""                  # main package path
    main: GoDep | None = None       # main module
    deps: list[GoDep] = field(default_factory=list)
    settings: dict[str, str] = field(default_factory=dict)

    @property
    def ldflags_x(self) -> dict[str, str]:
        """-X importpath.name=value pairs from the recorded -ldflags."""
        lf = self.settings.get("-ldflags", "")
        out = {}
        for m in re.finditer(r"-X[= ]?['\"]?([\w./\-]+)\.(\w+)=([^\s'\"]*)", lf):
            out[f"{m.group(1)}.{m.group(2)}"] = m.group(3)
        return out


def _elf_sections(d) -> tuple[dict[str, tuple[int, int, int]], list[tuple[int, int, int]], str, int]:
    """Return ({name: (offset, size, addr)}, loads[(vaddr, off, filesz)], endian, ptrsize)."""
    if d[:4] != b"\x7fELF":
        raise ValueError("not ELF")
    is64, e = d[4] == 2, ("<" if d[5] == 1 else ">")
    if is64:
        (_, _, _, _, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, shstrndx) = struct.unpack_from(e + "HHIQQQIHHHHHH", d, 16)
    else:
        (_, _, _, _, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, shstrndx) = struct.unpack_from(e + "HHIIIIIHHHHHH", d, 16)
    secs_raw = []
    for i in range(shnum if shoff else 0):
        off = shoff + i * shentsize
        if is64:
            name, _t, _f, addr, so, sz = struct.unpack_from(e + "IIQQQQ", d, off)
        else:
            name, _t, _f, addr, so, sz = struct.unpack_from(e + "IIIIII", d, off)
        secs_raw.append((name, so, sz, addr))
    secs = {}
    if secs_raw and shstrndx < len(secs_raw):
        stro = secs_raw[shstrndx][1]
        for name, so, sz, addr in secs_raw:
            end = d.find(b"\0", stro + name)
            secs[bytes(d[stro + name:end]).decode(errors="replace")] = (so, sz, addr)
    loads = []
    for i in range(phnum):
        off = phoff + i * phentsize
        if is64:
            p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(e + "IIQQQQQQ", d, off)
        else:
            p_type, p_offset, p_vaddr, _, p_filesz, _, _, _ = struct.unpack_from(e + "IIIIIIII", d, off)
        if p_type == 1:
            loads.append((p_vaddr, p_offset, p_filesz))
    return secs, loads, e, 8 if is64 else 4


def _uvarint(d, i: int) -> tuple[int, int]:
    x, s = 0, 0
    while True:
        b = d[i]
        i += 1
        x |= (b & 0x7F) << s
        if b < 0x80:
            return x, i
        s += 7


def read_buildinfo(path: str | Path) -> GoBuildInfo | None:
    try:
        with open(path, "rb") as fh:
            if fh.read(4) != b"\x7fELF":
                return None
            fh.seek(0)
            try:
                d = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            except ValueError:
                return None
            try:
                return _read(d)
            finally:
                d.close()
    except (OSError, struct.error, IndexError, ValueError):
        return None


def _read(d) -> GoBuildInfo | None:
    secs, loads, e, _ = _elf_sections(d)
    off = secs[".go.buildinfo"][0] if ".go.buildinfo" in secs else d.find(MAGIC)
    if off is None or off < 0 or d[off:off + 14] != MAGIC:
        return None
    ptrsize, flags = d[off + 14], d[off + 15]
    if flags & 2:   # Go >= 1.18: inline varint-prefixed strings
        i = off + 32
        n, i = _uvarint(d, i)
        version = bytes(d[i:i + n]).decode(errors="replace")
        i += n
        n, i = _uvarint(d, i)
        modinfo = bytes(d[i:i + n]).decode(errors="replace")
    else:          # older: pointers to Go string headers
        be = flags & 1
        pe = (">" if be else "<") + ("Q" if ptrsize == 8 else "I")

        def v2o(va):
            for vaddr, o, sz in loads:
                if vaddr <= va < vaddr + sz:
                    return o + va - vaddr
            return None

        def gostr(ptr_off):
            hdr = v2o(struct.unpack_from(pe, d, ptr_off)[0])
            if hdr is None:
                return ""
            data, = struct.unpack_from(pe, d, hdr)
            ln, = struct.unpack_from(pe, d, hdr + ptrsize)
            o = v2o(data)
            return bytes(d[o:o + ln]).decode(errors="replace") if o is not None else ""
        version = gostr(off + 16)
        modinfo = gostr(off + 16 + ptrsize)
    if len(modinfo) >= 33 and modinfo[-17] == "\n":
        modinfo = modinfo[16:-16]
    return parse_modinfo(version, modinfo)


def parse_modinfo(version: str, modinfo: str) -> GoBuildInfo:
    bi = GoBuildInfo(go_version=version)
    last: GoDep | None = None
    for line in modinfo.splitlines():
        f = line.split("\t")
        if not f:
            continue
        if f[0] == "path" and len(f) > 1:
            bi.path = f[1]
        elif f[0] == "mod" and len(f) > 2:
            bi.main = last = GoDep(f[1], f[2], f[3] if len(f) > 3 else "")
        elif f[0] == "dep" and len(f) > 2:
            last = GoDep(f[1], f[2], f[3] if len(f) > 3 else "")
            bi.deps.append(last)
        elif f[0] == "=>" and len(f) > 1 and last:
            last.replace_path = f[1]
            last.replace_version = f[2] if len(f) > 2 else ""
            if len(f) > 3:
                last.sum = f[3]
        elif f[0] == "build" and len(f) > 1:
            k, _, v = f[1].partition("=")
            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                v = v[1:-1].replace('\\"', '"')
            bi.settings[k] = v
    return bi


def go_version_semver(go_version: str) -> str:
    """'go1.26.2' -> '1.26.2' (OSV 'stdlib' versions); 'devel ...' -> ''"""
    m = re.match(r"^go(\d+(?:\.\d+){0,2})((?:rc|beta)\d+)?", go_version or "")
    if not m:
        return ""
    v = m.group(1)
    if v.count(".") == 1:
        v += ".0"
    return v + (f"-{m.group(2)}" if m.group(2) else "")


# ------------------------------------------------------------------ kernel modules
def read_kmod_info(path: str | Path) -> dict[str, str] | None:
    p = Path(path)
    data = p.read_bytes()
    if p.suffix == ".xz":
        data = lzma.decompress(data)
    elif p.suffix == ".zst":
        from .rootfs import _decompress
        data = _decompress(".zst", data)
    elif p.suffix == ".gz":
        import gzip
        data = gzip.decompress(data)
    try:
        secs, _, _, _ = _elf_sections(data)
    except (ValueError, struct.error):
        return None
    if ".modinfo" not in secs:
        return None
    o, sz, _ = secs[".modinfo"]
    out: dict[str, str] = {}
    for kv in data[o:o + sz].split(b"\0"):
        if b"=" in kv:
            k, v = kv.decode(errors="replace").split("=", 1)
            out.setdefault(k, v)
    return out
