"""Minimal, dependency-free ELF reader (32/64-bit, LE/BE).

Extracts what the BOM/VEX layers need: DT_NEEDED, SONAME, RPATH/RUNPATH,
imported/exported dynamic symbols, GNU build-id and basic hardening flags.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path

PT_LOAD, PT_DYNAMIC, PT_INTERP, PT_NOTE = 1, 2, 3, 4
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
SHT_DYNSYM = 11
DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT = 1, 4, 5, 6, 10, 11
DT_SONAME, DT_RPATH, DT_FLAGS, DT_RUNPATH = 14, 15, 30, 29
DT_GNU_HASH, DT_FLAGS_1 = 0x6FFFFEF5, 0x6FFFFFFB
DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x8, 0x1, 0x08000000


@dataclass
class ElfInfo:
    path: str
    elf_class: int
    machine: int
    etype: int
    needed: list[str] = field(default_factory=list)
    soname: str | None = None
    rpath: list[str] = field(default_factory=list)
    runpath: list[str] = field(default_factory=list)
    interp: str | None = None
    imports: set[str] = field(default_factory=set)
    exports: set[str] = field(default_factory=set)
    build_id: str | None = None
    nx: bool | None = None
    relro: str = "none"          # none | partial | full
    pie: bool = False
    stack_protector: bool = False
    fortify: bool = False

    @property
    def is_executable(self) -> bool:
        return self.etype == 2 or (self.etype == 3 and self.interp is not None)


MACHINES = {3: "x86", 62: "x86_64", 40: "arm", 183: "aarch64", 8: "mips", 20: "ppc", 21: "ppc64", 22: "s390",
            243: "riscv"}


def is_elf(path: str | Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse(path: str | Path) -> ElfInfo | None:
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    if data[:4] != b"\x7fELF" or len(data) < 52:
        return None
    try:
        return _parse(str(path), data)
    except (struct.error, IndexError, ValueError):
        return None


def _parse(path: str, d: bytes) -> ElfInfo:
    cls, enc = d[4], d[5]
    e = "<" if enc == 1 else ">"
    is64 = cls == 2
    if is64:
        (etype, machine, _, _, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, _) = \
            struct.unpack_from(e + "HHIQQQIHHHHHH", d, 16)
    else:
        (etype, machine, _, _, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, _) = \
            struct.unpack_from(e + "HHIIIIIHHHHHH", d, 16)
    info = ElfInfo(path=path, elf_class=64 if is64 else 32, machine=machine, etype=etype)

    # program headers
    loads, dyn_off, dyn_size = [], None, 0
    for i in range(phnum):
        off = phoff + i * phentsize
        if is64:
            p_type, p_flags, p_offset, p_vaddr, _, p_filesz, _, _ = struct.unpack_from(e + "IIQQQQQQ", d, off)
        else:
            p_type, p_offset, p_vaddr, _, p_filesz, _, p_flags, _ = struct.unpack_from(e + "IIIIIIII", d, off)
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == PT_DYNAMIC:
            dyn_off, dyn_size = p_offset, p_filesz
        elif p_type == PT_INTERP:
            info.interp = d[p_offset:p_offset + p_filesz].rstrip(b"\0").decode(errors="replace")
        elif p_type == PT_GNU_STACK:
            info.nx = not (p_flags & 0x1)
        elif p_type == PT_GNU_RELRO:
            info.relro = "partial"
        elif p_type == PT_NOTE:
            _parse_notes(info, d, p_offset, p_filesz, e)

    def v2o(vaddr: int) -> int | None:
        for va, off, sz in loads:
            if va <= vaddr < va + max(sz, 1):
                return off + (vaddr - va)
        return None

    # section headers (for DYNSYM size)
    dynsym_sec = None
    for i in range(shnum if shoff else 0):
        off = shoff + i * shentsize
        if is64:
            _, sh_type, _, _, sh_offset, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(e + "IIQQQQIIQQ", d, off)
        else:
            _, sh_type, _, _, sh_offset, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(e + "IIIIIIIIII", d, off)
        if sh_type == SHT_DYNSYM and sh_entsize:
            dynsym_sec = (sh_offset, sh_size // sh_entsize, sh_entsize)

    if dyn_off is None:
        return info
    entsz = 16 if is64 else 8
    tags: list[tuple[int, int]] = []
    for i in range(dyn_size // entsz):
        tag, val = struct.unpack_from(e + ("qQ" if is64 else "iI"), d, dyn_off + i * entsz)
        if tag == 0:
            break
        tags.append((tag, val))
    tv = {}
    for t, v in tags:
        tv.setdefault(t, v)
    strtab = v2o(tv.get(DT_STRTAB, 0)) if DT_STRTAB in tv else None

    def s(off: int) -> str:
        if strtab is None:
            return ""
        end = d.find(b"\0", strtab + off)
        return d[strtab + off:end].decode(errors="replace")

    for t, v in tags:
        if t == DT_NEEDED:
            info.needed.append(s(v))
        elif t == DT_SONAME:
            info.soname = s(v)
        elif t == DT_RPATH:
            info.rpath = [x for x in s(v).split(":") if x]
        elif t == DT_RUNPATH:
            info.runpath = [x for x in s(v).split(":") if x]
        elif t == DT_FLAGS and v & DF_BIND_NOW and info.relro == "partial":
            info.relro = "full"
        elif t == DT_FLAGS_1:
            if v & DF_1_NOW and info.relro == "partial":
                info.relro = "full"
            if v & DF_1_PIE:
                info.pie = True
    if etype == 3 and info.interp:
        info.pie = True

    # dynamic symbols
    if dynsym_sec:
        sym_off, count, symsz = dynsym_sec
    elif DT_SYMTAB in tv:
        sym_off = v2o(tv[DT_SYMTAB])
        symsz = tv.get(DT_SYMENT, 24 if is64 else 16)
        count = _count_from_hash(d, e, tv, v2o, is64) or 0
    else:
        sym_off, count, symsz = None, 0, 0
    if sym_off is not None and strtab is not None:
        for i in range(1, count):
            off = sym_off + i * symsz
            if is64:
                st_name, st_info, _, st_shndx, _, _ = struct.unpack_from(e + "IBBHQQ", d, off)
            else:
                st_name, _, _, st_info, _, st_shndx = struct.unpack_from(e + "IIIBBH", d, off)
            name = s(st_name)
            if not name:
                continue
            bind = st_info >> 4
            if st_shndx == 0:
                info.imports.add(name)
            elif bind in (1, 2):
                info.exports.add(name)
    info.stack_protector = "__stack_chk_fail" in info.imports
    info.fortify = any(n.endswith("_chk") and n.startswith("__") and n != "__stack_chk_fail" for n in info.imports)
    return info


def _count_from_hash(d, e, tv, v2o, is64) -> int | None:
    if DT_HASH in tv:
        off = v2o(tv[DT_HASH])
        if off is not None:
            _, nchain = struct.unpack_from(e + "II", d, off)
            return nchain
    if DT_GNU_HASH in tv:
        off = v2o(tv[DT_GNU_HASH])
        if off is None:
            return None
        nbuckets, symoffset, bloom_size, _ = struct.unpack_from(e + "IIII", d, off)
        buckets_off = off + 16 + bloom_size * (8 if is64 else 4)
        buckets = struct.unpack_from(e + f"{nbuckets}I", d, buckets_off)
        last = max(buckets) if buckets else 0
        if last < symoffset:
            return symoffset
        chains_off = buckets_off + nbuckets * 4
        while True:
            h, = struct.unpack_from(e + "I", d, chains_off + (last - symoffset) * 4)
            last += 1
            if h & 1:
                return last
    return None


def _parse_notes(info: ElfInfo, d: bytes, off: int, size: int, e: str) -> None:
    end = off + size
    while off + 12 <= end:
        namesz, descsz, ntype = struct.unpack_from(e + "III", d, off)
        off += 12
        name = d[off:off + namesz].rstrip(b"\0")
        off += (namesz + 3) & ~3
        desc = d[off:off + descsz]
        off += (descsz + 3) & ~3
        if name == b"GNU" and ntype == 3:
            info.build_id = desc.hex()
