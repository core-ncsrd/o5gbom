"""Best-effort mapping from package names to NVD CPE vendor:product pairs.

Keys are matched against (in order): explicit component property ``o5g:cpe-product``,
Debian *source* package name, pkg-config name, component name. Users can extend or
override the table with ``--cpe-map file.json|yaml`` (``{"name": ["vendor:product", ...]}``).
Entries marked uncertain were not verified against the NVD CPE dictionary.
"""
from __future__ import annotations

import json
from pathlib import Path

DEFAULT_MAP: dict[str, list[str]] = {
    # Open5GS itself and what it vendors / pulls in as subprojects
    "open5gs": ["open5gs:open5gs"],
    "freediameter": ["freediameter:freediameter"],
    "cjson": ["cjson_project:cjson"],
    "usrsctp": ["usrsctp_project:usrsctp"],
    "libtins": ["libtins_project:libtins"],
    "mongodb": ["mongodb:mongodb"],
    # pkg-config names used by meson.build
    "gnutls": ["gnu:gnutls"],
    "libssl": ["openssl:openssl"],
    "libcrypto": ["openssl:openssl"],
    "libnghttp2": ["nghttp2:nghttp2"],
    "libmicrohttpd": ["gnu:libmicrohttpd"],
    "libcurl": ["haxx:curl", "haxx:libcurl"],
    "yaml-0.1": ["pyyaml:libyaml"],
    "libmongoc-1.0": ["mongodb:c_driver"],     # uncertain
    "mongoc2": ["mongodb:c_driver"],           # uncertain
    "talloc": ["samba:talloc"],
    "libcares": ["c-ares:c-ares"],
    "libidn": ["gnu:libidn"],
    # Debian / Ubuntu source package names
    "gnutls28": ["gnu:gnutls"],
    "openssl": ["openssl:openssl"],
    "nghttp2": ["nghttp2:nghttp2"],
    "libmicrohttpd-dev": ["gnu:libmicrohttpd"],
    "curl": ["haxx:curl", "haxx:libcurl"],
    "libyaml": ["pyyaml:libyaml"],
    "mongo-c-driver": ["mongodb:c_driver"],    # uncertain
    "c-ares": ["c-ares:c-ares"],
    "glibc": ["gnu:glibc"],
    "zlib": ["zlib:zlib"],
    "libpcap": ["tcpdump:libpcap"],
    "nettle": ["nettle_project:nettle"],
    "libtasn1-6": ["gnu:libtasn1"],
    "p11-kit": ["p11-kit_project:p11-kit"],
    "libunistring": ["gnu:libunistring"],
    "libidn2": ["gnu:libidn2"],
    "brotli": ["google:brotli"],
    "libzstd": ["facebook:zstandard"],
    "krb5": ["mit:kerberos_5"],
    "openldap": ["openldap:openldap"],
    "libssh": ["libssh:libssh"],
    "gmp": ["gmplib:gmp"],
    "libffi": ["libffi_project:libffi"],
    "libxml2": ["xmlsoft:libxml2"],
    "snappy": ["google:snappy"],
    "cyrus-sasl2": ["cyrus:cyrus-sasl"],
    "icu": ["icu-project:international_components_for_unicode"],
    "libgcrypt20": ["gnupg:libgcrypt"],
    "talloc-src": ["samba:talloc"],
    "lksctp-tools": [],
}


def load_map(path: str | None) -> dict[str, list[str]]:
    m = {k.lower(): list(v) for k, v in DEFAULT_MAP.items()}
    if path:
        text = Path(path).read_text()
        if path.endswith((".yaml", ".yml")):
            import yaml  # type: ignore
            extra = yaml.safe_load(text) or {}
        else:
            extra = json.loads(text)
        for k, v in extra.items():
            m[k.lower()] = [v] if isinstance(v, str) else list(v)
    return m


def lookup(cpe_map: dict[str, list[str]], *names: str | None) -> list[str]:
    for n in names:
        if n and n.lower() in cpe_map:
            return cpe_map[n.lower()]
    return []


def cpe23(vendor_product: str, version: str | None = None) -> str:
    vendor, product = vendor_product.split(":", 1)
    v = _cpe_escape(version) if version else "*"
    return f"cpe:2.3:a:{vendor}:{product}:{v}:*:*:*:*:*:*:*"


def _cpe_escape(s: str) -> str:
    out = []
    for ch in s:
        if ch.isalnum() or ch in "._-":
            out.append(ch)
        else:
            out.append("\\" + ch)
    return "".join(out)
