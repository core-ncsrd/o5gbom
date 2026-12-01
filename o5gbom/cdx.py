"""CycloneDX 1.6 document helpers, BOM-Link handling and serial/version registry."""
from __future__ import annotations

import copy
import datetime as _dt
import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, unquote

from . import TOOL_NAME, __version__

SPEC_VERSION = "1.6"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.6.schema.json"
# Fixed namespace so that serial numbers derived from a subject key are stable.
O5G_NS = uuid.UUID("0b6c1f0e-5a1d-4c7b-9a1e-6f35a4b5c0de")

_BOMLINK_RE = re.compile(
    r"^urn:cdx:(?P<serial>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
    r"/(?P<version>[1-9][0-9]*)(?:#(?P<ref>.+))?$"
)
_REF_SAFE = ":/@!$&'()*+,;=-._~"


# --------------------------------------------------------------------------- BOM-Link
def bom_link(serial: str, version: int, ref: str | None = None) -> str:
    """Build a BOM-Link URN. ``serial`` may be ``urn:uuid:...`` or a bare UUID."""
    s = serial[len("urn:uuid:"):] if serial.startswith("urn:uuid:") else serial
    base = f"urn:cdx:{s}/{int(version)}"
    return f"{base}#{quote(ref, safe=_REF_SAFE)}" if ref else base


def parse_bom_link(link: str) -> tuple[str, int, str | None]:
    m = _BOMLINK_RE.match(link)
    if not m:
        raise ValueError(f"not a BOM-Link: {link!r}")
    ref = m.group("ref")
    return "urn:uuid:" + m.group("serial").lower(), int(m.group("version")), unquote(ref) if ref else None


def link_to(bom: dict, ref: str | None = None) -> str:
    return bom_link(bom["serialNumber"], bom["version"], ref)


def safe_ref(*parts: str) -> str:
    """bom-refs are used as BOM-Link fragments, so keep them free of '#' and spaces."""
    s = ":".join(p for p in parts if p)
    return re.sub(r"[#\s]+", "_", s)


# --------------------------------------------------------------------------- documents
def utcnow() -> str:
    fixed = os.environ.get("SOURCE_DATE_EPOCH")
    if fixed:
        return _dt.datetime.fromtimestamp(int(fixed), _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_bom(metadata_component: dict | None = None, *, lifecycle: str | None = None,
            properties: list[dict] | None = None) -> dict:
    meta: dict[str, Any] = {
        "timestamp": utcnow(),
        "tools": {"components": [{
            "type": "application", "name": TOOL_NAME, "version": __version__,
            "description": "Open5GS linked BOM / VEX generator",
        }]},
    }
    if lifecycle:
        meta["lifecycles"] = [{"phase": lifecycle}]
    if metadata_component:
        meta["component"] = metadata_component
    if properties:
        meta["properties"] = properties
    return {
        "$schema": SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": None,  # assigned by Registry
        "version": None,
        "metadata": meta,
        "components": [],
        "services": [],
        "dependencies": [],
        "vulnerabilities": [],
    }


def prop(name: str, value: Any) -> dict:
    if isinstance(value, bool):
        value = "true" if value else "false"
    return {"name": name, "value": str(value)}


def props(**kv: Any) -> list[dict]:
    out = []
    for k, v in kv.items():
        if v is None or v == "" or v == []:
            continue
        name = "o5g:" + k.replace("_", "-")
        if isinstance(v, (list, tuple, set)):
            out.extend(prop(name, x) for x in sorted(map(str, v)))
        else:
            out.append(prop(name, v))
    return out


def get_prop(obj: dict, name: str, default: str | None = None) -> str | None:
    for p in obj.get("properties", []) or []:
        if p.get("name") == name:
            return p.get("value")
    return default


def get_props(obj: dict, name: str) -> list[str]:
    return [p["value"] for p in obj.get("properties", []) or [] if p.get("name") == name]


def add_dependency(bom: dict, ref: str, depends_on: Iterable[str]) -> None:
    deps = sorted(set(depends_on) - {ref})
    for d in bom["dependencies"]:
        if d["ref"] == ref:
            d["dependsOn"] = sorted(set(d.get("dependsOn", [])) | set(deps))
            return
    entry: dict[str, Any] = {"ref": ref}
    if deps:
        entry["dependsOn"] = deps
    bom["dependencies"].append(entry)


def iter_components(bom: dict) -> Iterable[dict]:
    stack = list(bom.get("components", []) or [])
    mc = (bom.get("metadata") or {}).get("component")
    if mc:
        stack.append(mc)
    while stack:
        c = stack.pop(0)
        yield c
        stack[0:0] = c.get("components", []) or []


def iter_services(bom: dict) -> Iterable[dict]:
    stack = list(bom.get("services", []) or [])
    while stack:
        s = stack.pop(0)
        yield s
        stack[0:0] = s.get("services", []) or []


def find_ref(bom: dict, ref: str) -> dict | None:
    for c in iter_components(bom):
        if c.get("bom-ref") == ref:
            return c
    for s in iter_services(bom):
        if s.get("bom-ref") == ref:
            return s
    return None


def finalize(bom: dict) -> dict:
    """Drop empty top-level arrays and dangling dependency refs (schema hygiene)."""
    refs = {c.get("bom-ref") for c in iter_components(bom)} | {s.get("bom-ref") for s in iter_services(bom)}
    refs.discard(None)
    clean = []
    for d in bom.get("dependencies", []):
        if d["ref"] not in refs:
            continue
        dd = {"ref": d["ref"]}
        on = [x for x in d.get("dependsOn", []) if x in refs]
        if on:
            dd["dependsOn"] = on
        clean.append(dd)
    bom["dependencies"] = clean
    for key in ("components", "services", "dependencies", "vulnerabilities"):
        if not bom.get(key):
            bom.pop(key, None)
    return bom


# --------------------------------------------------------------------------- registry
SELF_LINK = "urn:cdx:00000000-0000-0000-0000-000000000000/1"


def self_link(ref: str | None = None) -> str:
    return f"{SELF_LINK}#{quote(ref, safe=_REF_SAFE)}" if ref else SELF_LINK


def _replace_self(obj, real: str):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and v.startswith(SELF_LINK):
                obj[k] = real + v[len(SELF_LINK):]
            else:
                _replace_self(v, real)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            if isinstance(v, str) and v.startswith(SELF_LINK):
                obj[i] = real + v[len(SELF_LINK):]
            else:
                _replace_self(v, real)

def content_hash(bom: dict) -> str:
    d = copy.deepcopy(bom)
    d.pop("serialNumber", None)
    d.pop("version", None)
    (d.get("metadata") or {}).pop("timestamp", None)
    return hashlib.sha256(json.dumps(d, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class Registry:
    """Keeps serial numbers stable per subject and bumps ``version`` when content changes.

    BOM-Links pin ``serial/version``; a link therefore always resolves to the exact
    inventory it was written against. State lives in a small JSON file.
    """

    def __init__(self, state_file: str | os.PathLike | None):
        self.path = Path(state_file) if state_file else None
        self.state: dict[str, dict] = {}
        if self.path and self.path.exists():
            self.state = json.loads(self.path.read_text())

    def assign(self, key: str, bom: dict) -> dict:
        """Assign serial/version. Self-links written as ``SELF_LINK#ref`` are rewritten afterwards,
        so they do not perturb the content hash. The serial is derived from ``key`` plus the subject
        (metadata component name and version), so different products / releases / sites never share one."""
        mc = (bom.get("metadata") or {}).get("component") or {}
        product = get_prop(bom.get("metadata") or {}, "o5g:product") or ""
        key = f"{key}|{product}|{mc.get('name', '')}|{mc.get('version', '')}"
        h = content_hash(bom)
        ent = self.state.get(key)
        if ent is None:
            ent = {"serial": f"urn:uuid:{uuid.uuid5(O5G_NS, key)}", "version": 1, "hash": h}
        elif ent["hash"] != h:
            ent = {**ent, "version": ent["version"] + 1, "hash": h}
        self.state[key] = ent
        bom["serialNumber"] = ent["serial"]
        bom["version"] = ent["version"]
        _replace_self(bom, bom_link(ent["serial"], ent["version"]))
        self._save()
        return bom

    def _save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.state, indent=2, sort_keys=True))


# --------------------------------------------------------------------------- io
def write_bom(bom: dict, path: str | os.PathLike) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(bom, indent=2, ensure_ascii=False) + "\n")
    return p


def load_bom(path: str | os.PathLike) -> dict:
    d = json.loads(Path(path).read_text())
    if d.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{path}: not a CycloneDX BOM")
    return d


def validate(bom: dict) -> list[str]:
    """Validate against the bundled CycloneDX 1.6 JSON schema (needs ``jsonschema``)."""
    try:
        import jsonschema  # type: ignore
        from referencing import Registry as RefRegistry, Resource  # type: ignore
    except ImportError:  # pragma: no cover
        return ["jsonschema not installed - validation skipped"]
    sd = Path(__file__).parent / "schema"
    main = json.loads((sd / "bom-1.6.schema.json").read_text())
    reg = RefRegistry()
    for name in ("spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json"):
        f = sd / name
        if f.exists():
            reg = reg.with_resource(name, Resource.from_contents(json.loads(f.read_text())))
            reg = reg.with_resource(f"http://cyclonedx.org/schema/{name}", Resource.from_contents(json.loads(f.read_text())))
    v = jsonschema.Draft7Validator(main, registry=reg, format_checker=jsonschema.FormatChecker())
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in v.iter_errors(bom)]
