from __future__ import annotations

from pathlib import Path

from .. import artifact, deployment, meson, source
from ..nf import NFS, binary_of_nf
from .base import Profile


class Open5GS(Profile):
    key = "open5gs"
    display = "Open5GS"
    versioning = "release"
    nfs = NFS
    default_sbi_port = 7777

    def detect(self, src: Path) -> bool:
        mb = src / "meson.build"
        return mb.is_file() and "project('open5gs'" in mb.read_text(errors="replace").replace('"', "'")

    def binary_of(self, nf: str) -> str:
        return binary_of_nf(nf)

    def build_source(self, src, *, cpe_map, assign, opts) -> dict[str, dict]:
        out = {}
        webui = None
        if not opts.get("no_webui"):
            webui = source.build_webui_sbom(src, version=meson.parse_project(src).version,
                                            include_dev=opts.get("webui_dev", False))
            if webui:
                assign("webui", webui)
                out["webui"] = webui
        from .. import cdx
        bom = source.build_source_sbom(src, cpe_map=cpe_map, webui_link=cdx.link_to(webui, "o5g:webui") if webui else None)
        bom["metadata"]["properties"] += cdx.props(product=self.key)
        assign("source", bom)
        out["source"] = bom
        return out

    def build_artifact(self, rfs, **kw) -> dict:
        from .. import cdx
        bom = artifact.build_artifact_sbom(rfs, **kw)
        bom["metadata"]["properties"] += cdx.props(product=self.key)
        return bom

    def collect_instances(self, config_paths, fd_dirs, pol, enabled_units):
        return deployment.collect_instances(config_paths, fd_dirs, pol, enabled_units)
