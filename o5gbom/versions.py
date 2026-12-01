"""Version parsing and NVD-style range matching."""
from __future__ import annotations

import re
from functools import cmp_to_key

_PRE = {"dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "pre": -1, "rc": -1}


def upstream_version(v: str | None) -> str | None:
    """Debian/RPM-ish version -> upstream version ('1:1.59.0-1ubuntu0.1' -> '1.59.0')."""
    if not v:
        return v
    s = v.split(":", 1)[1] if re.match(r"^\d+:", v) else v
    if "-" in s:
        s = s.rsplit("-", 1)[0]
    s = re.split(r"[~+]", s, maxsplit=1)[0]
    s = re.sub(r"(?i)\.?(dfsg|ds|really.*|repack).*$", "", s)
    return s.lstrip("vV") or v


def has_distro_revision(v: str | None) -> bool:
    """True when a package version carries a distro revision (fixes may be backported)."""
    if not v:
        return False
    s = v.split(":", 1)[1] if re.match(r"^\d+:", v) else v
    return "-" in s or bool(re.search(r"(ubuntu|deb|el\d|\+b\d|build\d)", s))


def _tokens(v: str):
    v = v.lower().lstrip("v")
    out = []
    for part in re.split(r"[.\-_+~]", v):
        for tok in re.findall(r"\d+|[a-z]+", part):
            out.append(tok)
    return out


def compare(a: str, b: str) -> int:
    ta, tb = _tokens(a), _tokens(b)
    n = max(len(ta), len(tb))
    for i in range(n):
        x = ta[i] if i < len(ta) else None
        y = tb[i] if i < len(tb) else None
        if x == y:
            continue
        if (x is None and y and y.isdigit() and int(y) == 0) or (y is None and x and x.isdigit() and int(x) == 0):
            continue
        if x is None:
            return 1 if (y and not y.isdigit() and y in _PRE) else -1
        if y is None:
            return -1 if (not x.isdigit() and x in _PRE) else 1
        if x.isdigit() and y.isdigit():
            if int(x) != int(y):
                return -1 if int(x) < int(y) else 1
            continue
        if x.isdigit() != y.isdigit():
            # pre-release words sort before numbers
            if not x.isdigit():
                return -1 if x in _PRE else 1
            return 1 if y in _PRE else -1
        px, py = _PRE.get(x, 0), _PRE.get(y, 0)
        if px != py:
            return -1 if px < py else 1
        return -1 if x < y else 1
    return 0


sort_key = cmp_to_key(compare)


def cpe_parts(cpe: str) -> list[str]:
    # split on unescaped ':'
    return re.split(r"(?<!\\):", cpe)


def match_cpe_range(version: str, m: dict) -> bool | None:
    """Evaluate an NVD cpeMatch entry for ``version``. Returns None if no version info."""
    parts = cpe_parts(m.get("criteria", ""))
    cv = parts[5] if len(parts) > 5 else "*"
    si, se = m.get("versionStartIncluding"), m.get("versionStartExcluding")
    ei, ee = m.get("versionEndIncluding"), m.get("versionEndExcluding")
    if cv not in ("*", "-", ""):
        cv = cv.replace("\\", "")
        upd = parts[6] if len(parts) > 6 else "*"
        if upd not in ("*", "-", ""):
            return compare(version, f"{cv}-{upd}") == 0 or compare(version, cv + upd) == 0
        return compare(version, cv) == 0
    if not any((si, se, ei, ee)):
        return None if cv == "*" else False
    if si and compare(version, si) < 0:
        return False
    if se and compare(version, se) <= 0:
        return False
    if ei and compare(version, ei) > 0:
        return False
    if ee and compare(version, ee) >= 0:
        return False
    return True


_RANGE_TEXT = [
    (re.compile(r"\b(?:up to|through|until|and including)\s+(?:version\s+)?v?(\d[\w.\-]*)", re.I), "le"),
    (re.compile(r"\bv?(\d[\w.\-]*\d)\s+and\s+(?:earlier|prior|below|older)", re.I), "le"),
    (re.compile(r"\b(?:before|prior to|below|earlier than|<)\s*(?:version\s+)?v?(\d[\w.\-]*\d)", re.I), "lt"),
    (re.compile(r"(?:upgrad\w+|update\w*) to (?:version\s+)?v?(\d[\w.\-]*\d)", re.I), "lt"),
    (re.compile(r"\bfixed in (?:version\s+)?v?(\d[\w.\-]*\d)", re.I), "lt"),
]


def range_from_text(text: str) -> tuple[str, str] | None:
    """Heuristic affected-range from description text: ('le'|'lt', version)."""
    for rx, op in _RANGE_TEXT:
        m = rx.search(text or "")
        if m:
            return op, m.group(1).rstrip(".")
    return None


def in_text_range(version: str, rng: tuple[str, str]) -> bool:
    op, v = rng
    c = compare(version, v)
    return c <= 0 if op == "le" else c < 0


# ----------------------------------------------------------------------------- semver (Go modules, OSV)
_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.\-]+))?(?:\+([0-9A-Za-z.\-]+))?$")


def parse_semver(v: str | None):
    if not v:
        return None
    m = _SEMVER.match(v.strip())
    if not m:
        return None
    maj, mi, pa, pre, _build = m.groups()
    return int(maj), int(mi or 0), int(pa or 0), tuple(pre.split(".")) if pre else ()


def semver_compare(a: str, b: str) -> int:
    """Semantic-version comparison (pre-releases sort before releases; Go pseudo-versions are pre-releases).
    Falls back to :func:`compare` when either side is not semver."""
    pa, pb = parse_semver(a), parse_semver(b)
    if pa is None or pb is None:
        return compare(a, b)
    if pa[:3] != pb[:3]:
        return -1 if pa[:3] < pb[:3] else 1
    xa, xb = pa[3], pb[3]
    if xa == xb:
        return 0
    if not xa:
        return 1
    if not xb:
        return -1
    for i in range(max(len(xa), len(xb))):
        if i >= len(xa):
            return -1
        if i >= len(xb):
            return 1
        x, y = xa[i], xb[i]
        if x == y:
            continue
        if x.isdigit() and y.isdigit():
            return -1 if int(x) < int(y) else 1
        if x.isdigit() != y.isdigit():
            return -1 if x.isdigit() else 1
        return -1 if x < y else 1
    return 0


def describe_to_semver(desc: str | None) -> tuple[str | None, bool]:
    """'v4.2.3' -> ('4.2.3', False); 'v4.2.3-5-gabc1234' -> ('4.2.3', True)  (True = commits after the tag)."""
    if not desc:
        return None, False
    m = re.match(r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+?)?)(?:-(\d+)-g[0-9a-f]+)?(?:-dirty)?$", desc.strip())
    if not m:
        return None, False
    return m.group(1), bool(m.group(2))


def match_cpe_range_semver(version: str, m: dict) -> bool | None:
    """NVD cpeMatch evaluation with semver ordering (for Go-module versioned products)."""
    parts = cpe_parts(m.get("criteria", ""))
    cv = parts[5] if len(parts) > 5 else "*"
    si, se = m.get("versionStartIncluding"), m.get("versionStartExcluding")
    ei, ee = m.get("versionEndIncluding"), m.get("versionEndExcluding")
    c = semver_compare
    if cv not in ("*", "-", ""):
        return c(version, cv.replace("\\", "")) == 0
    if not any((si, se, ei, ee)):
        return None
    if si and c(version, si) < 0:
        return False
    if se and c(version, se) <= 0:
        return False
    if ei and c(version, ei) > 0:
        return False
    if ee and c(version, ee) >= 0:
        return False
    return True


def osv_range_affected(version: str, ranges: list[dict], versions_list: list[str] | None = None) -> bool:
    """Evaluate OSV 'affected' ranges (SEMVER/ECOSYSTEM events) for ``version``."""
    v = version.lstrip("v")
    if versions_list and any(semver_compare(v, x.lstrip("v")) == 0 for x in versions_list):
        return True
    for r in ranges or []:
        if r.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        def _ev_ver(e):
            val = next(iter(e.values()), "0")
            return "0.0.0-0" if val == "0" else val.lstrip("v")
        events = sorted(r.get("events", []), key=cmp_to_key(lambda a, b: semver_compare(_ev_ver(a), _ev_ver(b))))
        affected = False
        for e in events:
            if "introduced" in e:
                intro = e["introduced"]
                if intro == "0" or semver_compare(v, intro.lstrip("v")) >= 0:
                    affected = True
            elif "fixed" in e:
                if semver_compare(v, e["fixed"].lstrip("v")) >= 0:
                    affected = False
            elif "last_affected" in e:
                if semver_compare(v, e["last_affected"].lstrip("v")) > 0:
                    affected = False
        if affected:
            return True
    return False
