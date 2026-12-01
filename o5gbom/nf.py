"""Static knowledge about Open5GS network functions and their reference points."""
from __future__ import annotations

import re

# interface key -> (protocol, default port, transport, description)
INTERFACES: dict[str, dict] = {
    "sbi":      {"proto": "http", "port": 7777, "transport": "tcp", "desc": "5GC Service Based Interface (HTTP/2, JSON)"},
    "n32":      {"proto": "https", "port": 7777, "transport": "tcp", "desc": "N32-c / N32-f inter-PLMN SEPP interface"},
    "ngap":     {"proto": "sctp", "port": 38412, "transport": "sctp", "desc": "N2 / NGAP from gNB (carries NAS-5GS)"},
    "s1ap":     {"proto": "sctp", "port": 36412, "transport": "sctp", "desc": "S1-MME / S1AP from eNB (carries NAS-EPS)"},
    "pfcp":     {"proto": "udp", "port": 8805, "transport": "udp", "desc": "N4 / Sxa / Sxb PFCP control of user plane"},
    "gtpc":     {"proto": "udp", "port": 2123, "transport": "udp", "desc": "GTPv2-C (S11, S5/S8-C, S2b)"},
    "gtpu":     {"proto": "udp", "port": 2152, "transport": "udp", "desc": "GTP-U user plane (N3, N9, S1-U, S5-U)"},
    "diameter": {"proto": "diameter", "port": 3868, "transport": "sctp", "desc": "Diameter (S6a, S13, Gx, Gy, Rx, Cx, SWx, S6b)"},
    "metrics":  {"proto": "http", "port": 9090, "transport": "tcp", "desc": "Prometheus metrics endpoint"},
    "db":       {"proto": "mongodb", "port": 27017, "transport": "tcp", "desc": "MongoDB subscriber database"},
    "sgsap":    {"proto": "sctp", "port": 29118, "transport": "sctp", "desc": "SGsAP towards MSC/VLR"},
    "ike":      {"proto": "udp", "port": 500, "transport": "udp", "desc": "IKEv2 / IPsec (NWu, untrusted / trusted non-3GPP access)"},
    "nwu":      {"proto": "tcp", "port": 20000, "transport": "tcp", "desc": "NAS over NWu inside the IPsec tunnel"},
    "radius":   {"proto": "udp", "port": 1812, "transport": "udp", "desc": "RADIUS (TNGF / TNAP)"},
    "ftp":      {"proto": "ftp", "port": 2121, "transport": "tcp", "desc": "CDR transfer (CHF <-> CGF / billing server)"},
    "webui":    {"proto": "http", "port": 5000, "transport": "tcp", "desc": "Web console (subscriber provisioning UI / REST API)"},
}

NFS: dict[str, dict] = {
    "amf":  {"name": "Access and Mobility Management Function", "gen": "5gc", "ifaces": ["sbi", "ngap", "metrics"]},
    "smf":  {"name": "Session Management Function", "gen": "5gc", "ifaces": ["sbi", "pfcp", "gtpc", "gtpu", "diameter", "metrics"]},
    "upf":  {"name": "User Plane Function", "gen": "5gc", "ifaces": ["pfcp", "gtpu", "metrics"]},
    "ausf": {"name": "Authentication Server Function", "gen": "5gc", "ifaces": ["sbi"]},
    "udm":  {"name": "Unified Data Management", "gen": "5gc", "ifaces": ["sbi"]},
    "udr":  {"name": "Unified Data Repository", "gen": "5gc", "ifaces": ["sbi", "db"]},
    "pcf":  {"name": "Policy Control Function", "gen": "5gc", "ifaces": ["sbi", "db", "metrics"]},
    "nssf": {"name": "Network Slice Selection Function", "gen": "5gc", "ifaces": ["sbi"]},
    "bsf":  {"name": "Binding Support Function", "gen": "5gc", "ifaces": ["sbi"]},
    "nrf":  {"name": "NF Repository Function", "gen": "5gc", "ifaces": ["sbi"]},
    "scp":  {"name": "Service Communication Proxy", "gen": "5gc", "ifaces": ["sbi"]},
    "sepp": {"name": "Security Edge Protection Proxy", "gen": "5gc", "ifaces": ["sbi", "n32"]},
    "eir":  {"name": "Equipment Identity Register", "gen": "both", "ifaces": ["sbi", "diameter"]},
    "mme":  {"name": "Mobility Management Entity", "gen": "epc", "ifaces": ["s1ap", "gtpc", "diameter", "sgsap", "metrics"]},
    "sgwc": {"name": "Serving Gateway Control Plane", "gen": "epc", "ifaces": ["gtpc", "pfcp"]},
    "sgwu": {"name": "Serving Gateway User Plane", "gen": "epc", "ifaces": ["pfcp", "gtpu"]},
    "hss":  {"name": "Home Subscriber Server", "gen": "epc", "ifaces": ["diameter", "db", "metrics"]},
    "pcrf": {"name": "Policy and Charging Rules Function", "gen": "epc", "ifaces": ["diameter", "db", "metrics"]},
}

BINARY_RE = re.compile(r"^open5gs-([a-z0-9]+)d$")


def nf_of_binary(name: str) -> str | None:
    m = BINARY_RE.match(name)
    return m.group(1) if m and m.group(1) in NFS else None


def binary_of_nf(nf: str) -> str:
    return f"open5gs-{nf}d"


# Keyword evidence used to map vulnerability text to reference points.
IFACE_KEYWORDS: list[tuple[str, re.Pattern]] = [
    ("ngap", re.compile(r"\bngap|\bN2\b|\bnas[-_ ]?5gs|\bgmm[-_]|\b5GMM\b|\bnas_5gs|NGSetup|InitialUEMessage|\bgnb", re.I)),
    ("s1ap", re.compile(r"\bs1ap|\bS1-MME|\bemm[-_]|\besm[-_]|\bnas[-_ ]?eps|\benb\b|S1Setup", re.I)),
    ("pfcp", re.compile(r"\bpfcp|\bN4\b|\bSx[ab]?\b|\bPDR\b|\bFAR\b|\bQER\b|\bURR\b", re.I)),
    ("gtpc", re.compile(r"\bgtp-?c\b|\bgtpv2|\bs11|\bs5c|\bs5-c|\bs2b|create[_ ]session|\bgtp2?[-_]", re.I)),
    ("gtpu", re.compile(r"\bgtp-?u\b|\bgtpu|\bN3\b|\bN9\b|\bS1-U\b|user[- ]plane packet", re.I)),
    ("sbi", re.compile(r"\bsbi\b|lib/sbi|openapi|\bnudm|\bnamf|\bnsmf|\bnpcf|\bnnrf|\bnausf|\bnnssf|\bnbsf|\bnudr|HTTP/?2|"
                       r"nghttp2|microhttpd|\bjson\b|cJSON|\bSBI\b|ogs_sbi", re.I)),
    ("n32", re.compile(r"\bn32|\bsepp\b", re.I)),
    ("diameter", re.compile(r"diameter|freeDiameter|\bGx\b|\bGy\b|\bRx\b|\bS6a\b|\bS6b\b|\bS13\b|\bCx\b|\bSWx\b|"
                            r"\bCCA\b|\bCCR\b|_cca_|_ccr_|\bAIA\b|\bULA\b|fd_", re.I)),
    ("metrics", re.compile(r"metrics|prometheus", re.I)),
    ("http", re.compile(r"\bHTTP\b|HTTP/?2|net/http|\bREST\b|\bjson\b|nghttp2|microhttpd|\bgin\b", re.I)),
    ("db", re.compile(r"mongo|\bdbi\b|lib/dbi", re.I)),
    ("sgsap", re.compile(r"sgsap|\bSGs\b", re.I)),
    ("ike", re.compile(r"\bIKE(v2)?\b|IPsec|\bxfrm|\bNWu\b|EAP-5G|\bn3iwf|\btngf", re.I)),
    ("nwu", re.compile(r"\bNWu\b|NAS over TCP|nasTcpPort", re.I)),
    ("radius", re.compile(r"\bRADIUS\b", re.I)),
    ("ftp", re.compile(r"\bFTP\b|\bCDR\b|\bCGF\b|billing", re.I)),
    ("webui", re.compile(r"webconsole|web ?ui|web console|webui", re.I)),
]
IFACE_KEYWORDS.insert(5, ("sbi", re.compile(r"\bN(?:amf|smf|udm|udr|ausf|pcf|nssf|nrf|bsf|chf|nef)_[A-Za-z]|oauth2?|/token\b|"
                                            r"\bnnrf-|\bnudm-|\bnpcf-|\bnamf-|\bnsmf-|\bnchf-|\bnnef-", re.I)))


def interfaces_in_text(text: str) -> set[str]:
    return {k for k, rx in IFACE_KEYWORDS if rx.search(text or "")}




def nfs_in_text(text: str, table: dict | None = None) -> set[str]:
    """NF acronyms mentioned in free text (e.g. 'component AMF/MME', 'Nudm_SDM API')."""
    table = table or NFS
    names = sorted((n for n in table if n.isalnum()), key=len, reverse=True)
    rx = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(n.upper() for n in names) + r"|SGW-C|SGW-U)(?![A-Za-z0-9])")
    out = {m.group(1).lower().replace("-", "") for m in rx.finditer(text or "")}
    svc = re.compile(r"(?<![A-Za-z0-9])N(" + "|".join(names) + r")[_-][A-Za-z]", re.I)
    out |= {m.group(1).lower() for m in svc.finditer(text or "")}
    if "webconsole" in table and re.search(r"web ?console|webui|web ui", text or "", re.I):
        out.add("webconsole")
    return out & set(table)


SRC_PATH_RE = re.compile(r"\b(?:src|lib)/[A-Za-z0-9_\-./]+")


def source_paths_in_text(text: str) -> list[str]:
    return [p.rstrip(".,;:)") for p in SRC_PATH_RE.findall(text or "")]


def endpoint_relevant(iface: str, url: str, ifaces: set[str]) -> bool:
    """Is an endpoint relevant for a vulnerability touching ``ifaces``? ('http' = any HTTP server)."""
    return iface in ifaces or ("http" in ifaces and url.startswith(("http://", "https://")))
