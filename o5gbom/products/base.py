from __future__ import annotations

from pathlib import Path


class Profile:
    key = ""
    display = ""
    versioning = "release"           # "release" | "module"
    nfs: dict[str, dict] = {}
    default_sbi_port = 7777

    def detect(self, src: Path) -> bool:  # pragma: no cover - interface
        raise NotImplementedError

    def binary_of(self, nf: str) -> str:
        return nf

    def build_source(self, src, *, cpe_map, assign, opts) -> dict[str, dict]:  # pragma: no cover
        """Return {"source": bom, optional "webui": bom}; call ``assign(key, bom)`` in link order."""
        raise NotImplementedError

    def build_artifact(self, rfs, **kw) -> dict:  # pragma: no cover
        raise NotImplementedError

    def collect_instances(self, config_paths, fd_dirs, pol, enabled_units):  # pragma: no cover
        raise NotImplementedError

    # deployment: which interfaces receive traffic from which external (untrusted) source
    def inbound_external(self, nf: str, iface: str) -> str | None:
        if iface in ("ngap", "s1ap"):
            return "ran"
        if iface == "gtpu" and nf in ("upf", "sgwu"):
            return "ran"
        if iface in ("ike", "nwu", "radius"):
            return "non3gpp"
        return None
