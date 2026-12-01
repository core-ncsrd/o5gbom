"""Deployment BOM: CycloneDX *services* (SaaSBOM-style) derived from Open5GS configs.

Each configured NF instance becomes a service with endpoints, trust zone, authentication
and trust-boundary flags, and data flows to the peers it is configured to talk to.
Services link to the artifact component that implements them and to the source SBOM.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml

from . import cdx
from .nf import INTERFACES, NFS

DEFAULT_POLICY: dict = {
    "site": "open5gs-deployment",
    "zones": {},                      # zone -> [CIDR, ...]  (first match wins, checked before defaults)
    "interface_zones": {
        "sbi": "core-sbi", "n32": "inter-plmn", "ngap": "ran", "s1ap": "ran", "pfcp": "core-n4",
        "gtpc": "core-gtpc", "gtpu": "user-plane", "diameter": "core-diameter", "metrics": "oam",
        "db": "core-db", "sgsap": "core-sgs", "ike": "non3gpp-access", "nwu": "non3gpp-access",
        "radius": "non3gpp-access", "ftp": "core-charging", "webui": "oam",
    },
    # zones the operator attests an attacker cannot reach; VEX may then say protected_at_perimeter
    "protected_zones": ["host-local"],
    "untrusted_zones": ["ran", "user-plane", "inter-plmn", "data-network", "non3gpp-access"],
    "exclude": [],                    # instance names or NF names not deployed
    "include": [],                    # if set, only these instances / NFs
}

CLASSIFICATION = {
    "sbi": ("restricted", "SBI signalling: subscriber identifiers (SUPI/SUCI), auth vectors, policy and session context"),
    "n32": ("restricted", "inter-PLMN SBI signalling incl. subscriber identifiers"),
    "ngap": ("confidential", "NGAP + NAS-5GS signalling (UE identities, mobility, session management)"),
    "s1ap": ("confidential", "S1AP + NAS-EPS signalling (IMSI/GUTI, mobility, bearers)"),
    "pfcp": ("internal", "PFCP session rules (PDR/FAR/QER/URR), UE IP addresses, TEIDs"),
    "gtpc": ("confidential", "GTPv2-C session signalling incl. IMSI/MSISDN"),
    "gtpu": ("confidential", "subscriber user-plane traffic (GTP-U)"),
    "diameter": ("restricted", "Diameter AAA / policy / charging incl. authentication vectors"),
    "metrics": ("internal", "operational metrics"),
    "db": ("restricted", "subscriber records incl. long-term keys (K, OPc) and SQN"),
    "sgsap": ("confidential", "SGsAP signalling"),
    "ike": ("confidential", "IKEv2 / EAP-5G signalling incl. SUCI"),
    "nwu": ("confidential", "NAS signalling over NWu"),
    "radius": ("confidential", "RADIUS signalling (TNAP-TNGF)"),
    "ftp": ("restricted", "charging data records (CDRs)"),
    "webui": ("restricted", "subscriber provisioning incl. authentication keys (K, OPc)"),
}

EXTERNAL_SOURCES = {
    "ran": ("svc:ext:ran", "Radio Access Network (gNB / eNB)", "ran",
            "Base stations; reachable by anyone able to attach a base station or inject SCTP / GTP-U"),
    "non3gpp": ("svc:ext:non3gpp", "Non-3GPP access (UE over WLAN / TNAP)", "non3gpp-access",
                "UEs and access points reaching the N3IWF / TNGF over IKEv2/IPsec"),
}


def load_policy(path: str | None) -> dict:
    pol = json.loads(json.dumps(DEFAULT_POLICY))
    if path:
        text = Path(path).read_text()
        user = yaml.safe_load(text) if path.endswith((".yaml", ".yml")) else json.loads(text)
        for k, v in (user or {}).items():
            if isinstance(v, dict) and isinstance(pol.get(k), dict):
                pol[k].update(v)
            else:
                pol[k] = v
    return pol


# ----------------------------------------------------------------------------- model
@dataclass
class Endpoint:
    iface: str
    host: str
    port: int
    scheme: str
    zone: str = ""
    authenticated: bool = False
    tls: bool = False
    binds_all: bool = False

    @property
    def url(self) -> str:
        h = f"[{self.host}]" if ":" in self.host and not self.host.startswith("[") else self.host
        return f"{self.scheme}://{h}:{self.port}"


@dataclass
class Peer:
    iface: str
    host: str
    port: int
    scheme: str
    role: str = ""           # nrf, scp, upf, sgwc, smf, sepp, diameter peer identity, mongodb ...
    authenticated: bool = False
    target: str | None = None   # resolved instance name / external service ref


@dataclass
class Instance:
    name: str
    nf: str
    config_file: str
    endpoints: list[Endpoint] = field(default_factory=list)
    peers: list[Peer] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    diameter_identity: str | None = None


def _as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def _hosts(entry: dict) -> list[str]:
    hs = []
    for k in ("address", "addr", "name"):
        hs += [str(h) for h in _as_list(entry.get(k))]
    if not hs and entry.get("dev"):
        hs.append(f"dev:{entry['dev']}")
    return hs or ["0.0.0.0"]


def _uri_peer(iface: str, uri: str, role: str, tls_client: dict) -> Peer | None:
    u = urlparse(uri if "://" in uri else f"http://{uri}")
    if not u.hostname:
        return None
    port = u.port or (443 if u.scheme == "https" else 80)
    return Peer(iface, u.hostname, port, u.scheme or "http", role,
                authenticated=u.scheme == "https" and bool(tls_client.get("client_cert")))


def parse_instance(path: Path, data: dict) -> Instance | None:
    nf = next((k for k in data if k in NFS), None)
    if not nf:
        return None
    sect = data.get(nf) or {}
    inst = Instance(name=path.stem, nf=nf, config_file=str(path))
    tls = ((sect.get("default") or {}).get("tls") or {})
    tls_srv, tls_cli = tls.get("server") or {}, tls.get("client") or {}

    for iface in ("sbi", "ngap", "s1ap", "pfcp", "gtpc", "gtpu", "metrics", "sgsap"):
        cfg = sect.get(iface)
        if cfg is None:
            continue
        servers = cfg.get("server") if isinstance(cfg, dict) else cfg   # new (>=2.7) vs old list format
        info = INTERFACES[iface]
        for s in _as_list(servers):
            if not isinstance(s, dict):
                continue
            scheme = s.get("scheme") or (tls_srv.get("scheme") if iface == "sbi" else None) or info["proto"]
            port = int(s.get("port") or (443 if scheme == "https" and iface == "sbi" and not s.get("port") and
                                         tls_srv else info["port"]))
            if iface == "sbi" and scheme == "https" and not s.get("port"):
                port = 443
            for h in _hosts(s):
                is_tls = scheme == "https"
                auth = is_tls and bool(s.get("verify_client", tls_srv.get("verify_client")))
                inst.endpoints.append(Endpoint(iface, h, port, scheme, tls=is_tls, authenticated=auth,
                                               binds_all=h in ("0.0.0.0", "::")))
        if isinstance(cfg, dict):
            cli = cfg.get("client") or {}
            for role, lst in cli.items():
                for c in _as_list(lst):
                    if not isinstance(c, dict):
                        continue
                    if "uri" in c:
                        p = _uri_peer(iface, c["uri"], role, tls_cli)
                        if p:
                            inst.peers.append(p)
                    else:
                        for h in _hosts(c):
                            inst.peers.append(Peer(iface, h, int(c.get("port") or info["port"]), info["proto"], role))
    # old (<2.7) format: top-level nrf/scp sbi client lists
    for role in ("nrf", "scp"):
        if role in data and role != nf and isinstance(data[role], dict):
            for c in _as_list(data[role].get("sbi")):
                if isinstance(c, dict):
                    for h in _hosts(c):
                        inst.peers.append(Peer("sbi", h, int(c.get("port") or 7777), "http", role))

    # SEPP N32
    n32 = sect.get("n32") or {}
    for s in _as_list(n32.get("server")):
        if isinstance(s, dict):
            scheme = s.get("scheme", "https")
            for h in _hosts(s):
                inst.endpoints.append(Endpoint("n32", h, int(s.get("port") or 443), scheme, tls=scheme == "https",
                                               authenticated=scheme == "https"))
            n32f = s.get("n32f")
            if isinstance(n32f, dict):
                for h in _hosts(n32f):
                    inst.endpoints.append(Endpoint("n32", h, int(n32f.get("port") or 443), n32f.get("scheme", "https"),
                                                   tls=True, authenticated=True))
    for role, lst in (n32.get("client") or {}).items():
        for c in _as_list(lst):
            if isinstance(c, dict) and c.get("uri"):
                p = _uri_peer("n32", c["uri"], f"{role}:{c.get('receiver', '')}", {"client_cert": True})
                if p:
                    if c.get("resolve"):
                        p.host = str(c["resolve"])
                    inst.peers.append(p)

    # database
    db_uri = data.get("db_uri") or sect.get("db_uri")
    if db_uri:
        u = urlparse(db_uri)
        inst.peers.append(Peer("db", u.hostname or "localhost", u.port or 27017, u.scheme or "mongodb", "mongodb",
                               authenticated=bool(u.username)))
    return inst


def parse_freediameter(inst: Instance, conf_text: str) -> None:
    text = re.sub(r"#.*", "", conf_text)
    ident = re.search(r'Identity\s*=\s*"([^"]+)"', text)
    inst.diameter_identity = ident.group(1) if ident else None
    has_tls = bool(re.search(r"TLS_Cred\s*=", text))
    port = int(m.group(1)) if (m := re.search(r"\bPort\s*=\s*(\d+)\s*;", text)) else 3868
    listens = re.findall(r'ListenOn\s*=\s*"([^"]+)"', text) or ["0.0.0.0"]
    peers = list(re.finditer(r'ConnectPeer\s*=\s*"([^"]+)"\s*\{([^}]*)\}', text))
    all_no_tls = bool(peers) and all("No_TLS" in p.group(2) for p in peers)
    for h in listens:
        inst.endpoints.append(Endpoint("diameter", h, port, "diameter", tls=has_tls and not all_no_tls,
                                       authenticated=has_tls and not all_no_tls, binds_all=h in ("0.0.0.0", "::")))
    for p in peers:
        body = p.group(2)
        to = re.search(r'ConnectTo\s*=\s*"([^"]+)"', body)
        pp = re.search(r"\bPort\s*=\s*(\d+)", body)
        inst.peers.append(Peer("diameter", to.group(1) if to else p.group(1), int(pp.group(1)) if pp else 3868,
                               "diameter", role=p.group(1), authenticated=has_tls and "No_TLS" not in body))
    if not has_tls:
        inst.notes.append("freeDiameter: no TLS_Cred configured")


# ----------------------------------------------------------------------------- zones
def zone_for(host: str, iface: str, pol: dict) -> str:
    if host in ("localhost", "localhost.localdomain", "ip6-localhost"):
        host = "127.0.0.1"
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        for zone, cidrs in (pol.get("zones") or {}).items():
            for c in _as_list(cidrs):
                try:
                    if ip in ipaddress.ip_network(str(c), strict=False):
                        return zone
                except ValueError:
                    continue
        if ip.is_loopback:
            return "host-local"
    return pol["interface_zones"].get(iface, "core")


# ----------------------------------------------------------------------------- builder
def collect_instances(config_paths: list[str | Path], fd_dirs: list[str | Path] | None = None,
                      pol: dict | None = None, enabled_units: set[str] | None = None) -> list[Instance]:
    pol = pol or load_policy(None)
    files: list[Path] = []
    for cp in config_paths:
        p = Path(cp)
        if p.is_dir():
            files += sorted(list(p.glob("*.yaml")) + list(p.glob("*.yml")) + list(p.glob("*.yaml.in")))
        elif p.exists():
            files.append(p)
    fd_search = [Path(d) for d in (fd_dirs or [])] + [p if p.is_dir() else p.parent for p in map(Path, config_paths)]
    fd_search += [d.parent / "freeDiameter" for d in list(fd_search)]
    out = []
    for f in files:
        raw = f.read_text(errors="replace")
        raw = re.sub(r"@(\w+)@", lambda m: {"sysconfdir": "/etc", "localstatedir": "/var",
                                             "libdir": "/usr/lib"}.get(m.group(1), "/"), raw)
        try:
            data = yaml.safe_load(raw) or {}
        except yaml.YAMLError as e:
            raise ValueError(f"{f}: {e}") from e
        if not isinstance(data, dict):
            continue
        inst = parse_instance(f.with_name(f.name.replace(".yaml.in", ".yaml")), data)
        if not inst:
            continue
        inst.config_file = str(f)
        sel = {inst.name, inst.nf}
        if pol.get("include") and not (sel & set(pol["include"])):
            continue
        if sel & set(pol.get("exclude") or []):
            continue
        if enabled_units is not None and f"open5gs-{inst.nf}d" not in enabled_units and inst.name not in enabled_units:
            continue
        fdc = (data.get(inst.nf) or {}).get("freeDiameter")
        if isinstance(fdc, str):
            cand = [Path(fdc)] + [d / Path(fdc).name for d in fd_search]
            hit = next((c for c in cand if c.is_file()), None)
            if hit:
                parse_freediameter(inst, hit.read_text(errors="replace"))
            else:
                inst.notes.append(f"freeDiameter config {fdc} not found")
        elif isinstance(fdc, dict):
            inst.notes.append("inline freeDiameter config not analysed")
        out.append(inst)
    return out


def systemd_enabled_units(root: str | Path) -> set[str]:
    out = set()
    for d in ("etc/systemd/system/multi-user.target.wants", "etc/systemd/system/default.target.wants"):
        p = Path(root) / d
        if p.is_dir():
            out |= {x.name.removesuffix(".service") for x in p.iterdir()}
    return out


def build_deployment_bom(instances: list[Instance], *, pol: dict | None = None,
                         artifact_boms: list[dict] | None = None, source_bom: dict | None = None,
                         service_artifact: dict[str, dict] | None = None, profile=None) -> dict:
    pol = pol or load_policy(None)
    if profile is None:
        from .products import get as _get_profile
        profile = _get_profile("open5gs")
    nf_table = profile.nfs
    artifact_boms = artifact_boms or []
    service_artifact = service_artifact or {}
    version = None
    for ab in artifact_boms:
        version = (cdx.get_prop(ab["metadata"]["component"], "o5g:open5gs-version") or
                   cdx.get_prop(ab["metadata"]["component"], "o5g:free5gc-version") or version)
    if not version and source_bom:
        version = source_bom["metadata"]["component"].get("version")

    # zones
    for inst in instances:
        for ep in inst.endpoints:
            ep.zone = zone_for(ep.host, ep.iface, pol)

    # server index for peer resolution
    index: dict[tuple[str, str, int], str] = {}
    ident_index: dict[str, str] = {}
    for inst in instances:
        for ep in inst.endpoints:
            index[(ep.iface, ep.host, ep.port)] = inst.name
            index.setdefault((ep.iface, ep.host, -1), inst.name)
        if inst.diameter_identity:
            ident_index[inst.diameter_identity] = inst.name

    ext_services: dict[str, dict] = {}

    def ext(ref: str, name: str, iface: str, desc: str, endpoint: str | None, zone: str, auth: bool | None = None):
        s = ext_services.get(ref)
        if not s:
            s = {"bom-ref": ref, "name": name, "description": desc, "trustZone": zone,
                 "x-trust-boundary": zone in pol["untrusted_zones"],
                 "endpoints": [], "properties": cdx.props(external=True, interface=iface)}
            if auth is not None:
                s["authenticated"] = auth
            ext_services[ref] = s
        if endpoint and endpoint not in s["endpoints"]:
            s["endpoints"].append(endpoint)
        return ref

    services: dict[str, dict] = {}
    deps: dict[str, set[str]] = {}
    flows: dict[str, list[dict]] = {}

    def svc_ref(name: str) -> str:
        return cdx.safe_ref("svc", name)

    for inst in instances:
        ref = svc_ref(inst.name)
        deps.setdefault(ref, set())
        for p in inst.peers:
            tgt = index.get((p.iface, p.host, p.port)) or index.get((p.iface, p.host, -1))
            if p.iface == "diameter" and not tgt:
                tgt = ident_index.get(p.role)
            if tgt and tgt != inst.name:
                p.target = svc_ref(tgt)
            elif p.iface == "db":
                p.target = ext("svc:ext:mongodb", "MongoDB", "db", "Subscriber database (external to Open5GS)",
                               f"mongodb://{p.host}:{p.port}", zone_for(p.host, "db", pol), p.authenticated)
            elif p.iface == "n32":
                p.target = ext(cdx.safe_ref("svc:ext:sepp", p.role.split(":", 1)[-1] or p.host), f"roaming SEPP {p.role}",
                               "n32", "Peer PLMN SEPP", f"{p.scheme}://{p.host}:{p.port}", "inter-plmn", True)
            elif tgt == inst.name:
                continue
            else:
                z = zone_for(p.host, p.iface, pol)
                p.target = ext(cdx.safe_ref("svc:ext", p.iface, p.role, p.host), f"external {p.role or p.iface} {p.host}",
                               p.iface, "configured peer not found among deployed instances",
                               f"{p.scheme}://{p.host}:{p.port}", z)
            deps[ref].add(p.target)
            cls, desc = CLASSIFICATION.get(p.iface, ("internal", p.iface))
            flows.setdefault(ref, []).append({
                "flow": "bi-directional", "classification": cls, "name": f"{p.iface} -> {p.role or p.target}",
                "description": desc, "source": [cdx.self_link(ref)],
                "destination": [cdx.self_link(p.target)]})

        # inbound from RAN / non-3GPP access
        for ep in inst.endpoints:
            kind = profile.inbound_external(inst.nf, ep.iface)
            if not kind:
                continue
            eref, ename, ezone, edesc = EXTERNAL_SOURCES[kind]
            src = ext(eref, ename, ep.iface, edesc, None, ezone, False)
            cls, desc = CLASSIFICATION.get(ep.iface, ("confidential", ep.iface))
            flows.setdefault(ref, []).append({
                "flow": "inbound", "classification": cls, "name": f"{ep.iface} from {ename.split(' (')[0]}",
                "description": desc, "source": [cdx.self_link(src)], "destination": [ep.url]})
        if inst.nf in ("upf", "sgwu"):
            dn = ext("svc:ext:dn", "Data Network (N6 / SGi)", "gtpu", "Packet data network behind the UPF", None,
                     "data-network", False)
            deps[ref].add(dn)
            flows.setdefault(ref, []).append({
                "flow": "bi-directional", "classification": "confidential", "name": "N6/SGi user traffic",
                "description": "decapsulated subscriber traffic to/from the data network",
                "source": [cdx.self_link(ref)], "destination": [cdx.self_link(dn)]})

    # build service objects
    src_refs = {c["bom-ref"] for c in cdx.iter_components(source_bom)} if source_bom else set()
    for inst in instances:
        ref = svc_ref(inst.name)
        info = nf_table.get(inst.nf, {"name": inst.nf, "ifaces": []})
        zones = sorted({ep.zone for ep in inst.endpoints})
        primary = next((ep.zone for i in info["ifaces"] for ep in inst.endpoints if ep.iface == i), zones[0] if zones else "core")
        inbound_untrusted = any(
            ext_services.get(src, {}).get("trustZone") in pol["untrusted_zones"]
            for f in flows.get(ref, []) for src in [x.split("#", 1)[-1] for x in f.get("source", [])])
        crosses = inbound_untrusted or any(z in pol["untrusted_zones"] for z in zones) or any(
            zone_for(p.host, p.iface, pol) in pol["untrusted_zones"] or p.iface == "n32" for p in inst.peers)
        listening = [ep for ep in inst.endpoints if ep.iface != "metrics"]
        s = {
            "bom-ref": ref, "provider": {"name": pol.get("operator", pol.get("site", "operator"))},
            "group": profile.key, "name": f"{inst.nf}" if inst.name == inst.nf else f"{inst.nf} ({inst.name})",
            "version": version or "unknown",
            "description": f"{profile.display} {inst.nf.upper()} - {info['name']}",
            "endpoints": sorted({ep.url for ep in inst.endpoints}),
            "authenticated": bool(listening) and all(ep.authenticated for ep in listening),
            "x-trust-boundary": crosses,
            "trustZone": primary,
            "properties": cdx.props(nf=inst.nf, instance=inst.name, config_file=inst.config_file,
                                    binary=profile.binary_of(inst.nf), zone=zones, note=inst.notes),
        }
        for ep in inst.endpoints:
            s["properties"] += [cdx.prop(f"o5g:endpoint:{ep.iface}",
                                         f"{ep.url} zone={ep.zone} tls={str(ep.tls).lower()} "
                                         f"auth={str(ep.authenticated).lower()}"
                                         + (" binds-all-interfaces" if ep.binds_all else ""))]
        if flows.get(ref):
            s["data"] = flows[ref]
        ext_refs = []
        art = service_artifact.get(inst.name) or service_artifact.get(inst.nf)
        cands = [art] if art else artifact_boms
        for ab in cands:
            hit = next((c for c in cdx.iter_components(ab) if cdx.get_prop(c, "o5g:nf") == inst.nf
                        and c["type"] == "application"), None)
            if hit:
                ext_refs.append({"type": "bom", "url": cdx.link_to(ab, hit["bom-ref"]),
                                 "comment": "implemented by (artifact SBOM)"})
                s["properties"] += cdx.props(artifact=ab["metadata"]["component"]["name"])
                break
        if source_bom and f"o5g:nf:{inst.nf}" in src_refs:
            ext_refs.append({"type": "bom", "url": cdx.link_to(source_bom, f"o5g:nf:{inst.nf}"),
                             "comment": "source SBOM component"})
        if ext_refs:
            s["externalReferences"] = ext_refs
        services[ref] = s

    meta = {"type": "platform", "bom-ref": "o5g:deployment", "name": pol.get("site", f"{profile.key}-deployment"),
            "version": version or "unknown", "description": f"{profile.display} deployment (services view)",
            "properties": cdx.props(product=profile.key, protected_zone=pol.get("protected_zones"),
                                    untrusted_zone=pol.get("untrusted_zones"))}
    ext_list = []
    for ab in artifact_boms:
        ext_list.append({"type": "bom", "url": cdx.link_to(ab), "comment": f"artifact SBOM: {ab['metadata']['component']['name']}"})
    if source_bom:
        ext_list.append({"type": "bom", "url": cdx.link_to(source_bom), "comment": "source SBOM"})
    if ext_list:
        meta["externalReferences"] = ext_list
    bom = cdx.new_bom(meta, lifecycle="operations", properties=cdx.props(layer="deployment", product=profile.key))
    bom["services"] = list(services.values()) + sorted(ext_services.values(), key=lambda s: s["bom-ref"])
    for ref, ds in deps.items():
        cdx.add_dependency(bom, ref, ds)
    cdx.add_dependency(bom, "o5g:deployment", list(services))
    return cdx.finalize(bom)
