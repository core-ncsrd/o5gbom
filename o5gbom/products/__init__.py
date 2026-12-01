"""Product profiles: everything that differs between 5G cores lives behind this interface.

A profile provides
  * ``nfs``           NF table: {nf: {"name", "ifaces", ...}}
  * ``detect(src)``   does this source tree belong to the product?
  * ``build_source``  source (+ UI) SBOMs
  * ``build_artifact``artifact SBOM for a RootFS
  * ``collect_instances`` deployment instances from config files
  * ``binary_of(nf)`` / ``versioning`` ("release" = one product version, "module" = per-NF/module versions)
"""
from __future__ import annotations

from pathlib import Path

from .base import Profile
from .free5gc import Free5GC
from .open5gs import Open5GS

PROFILES: dict[str, Profile] = {"open5gs": Open5GS(), "free5gc": Free5GC()}


def get(name: str) -> Profile:
    try:
        return PROFILES[name]
    except KeyError:
        raise ValueError(f"unknown product {name!r}; choose from {', '.join(PROFILES)}") from None


def detect(src: str | Path | None) -> Profile:
    if src:
        src = Path(src).expanduser()
        if not src.is_dir():
            raise ValueError(f"{src}: directory does not exist")
        for p in PROFILES.values():
            if p.detect(src):
                return p
        nfs = src / "NFs"
        if nfs.is_dir() and not any(nfs.glob("*/go.mod")):
            raise ValueError(f"{src}: looks like free5GC but NFs/*/go.mod are missing - the git submodules are not "
                             f"checked out. Run: git -C {src} submodule update --init --recursive")
        raise ValueError(f"{src}: could not detect the product (expected an Open5GS tree with meson.build, or a "
                         f"free5GC tree with NFs/*/go.mod); use --product to force")
    raise ValueError("no source tree given; pass --product")


def from_bom(bom: dict) -> Profile:
    from .. import cdx
    name = cdx.get_prop(bom.get("metadata", {}), "o5g:product") or \
        cdx.get_prop((bom.get("metadata") or {}).get("component", {}), "o5g:product") or "open5gs"
    return get(name)
