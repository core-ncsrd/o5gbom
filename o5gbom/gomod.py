"""go.mod / go.sum parsing (no Go toolchain required)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Require:
    path: str
    version: str
    indirect: bool = False


@dataclass
class GoMod:
    module: str = ""
    go: str = ""
    toolchain: str = ""
    requires: list[Require] = field(default_factory=list)
    replaces: dict[str, tuple[str, str]] = field(default_factory=dict)   # old[@ver] -> (new, newver)
    excludes: list[tuple[str, str]] = field(default_factory=list)
    sums: dict[tuple[str, str], str] = field(default_factory=dict)        # (path, version) -> h1:...

    def effective(self, r: Require) -> tuple[str, str, bool]:
        """Apply replace directives: returns (path, version, replaced?)."""
        for key in (f"{r.path}@{r.version}", r.path):
            if key in self.replaces:
                np, nv = self.replaces[key]
                return np, nv or r.version, True
        return r.path, r.version, False


def _strip_comment(line: str) -> tuple[str, str]:
    if "//" in line:
        i = line.index("//")
        return line[:i].strip(), line[i + 2:].strip()
    return line.strip(), ""


def parse_gomod(text: str) -> GoMod:
    gm = GoMod()
    block = None
    for raw in text.splitlines():
        line, comment = _strip_comment(raw)
        if not line:
            continue
        if block:
            if line == ")":
                block = None
                continue
            _directive(gm, block, line, comment)
            continue
        m = re.match(r"^(\w+)\s*\($", line)
        if m:
            block = m.group(1)
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            _directive(gm, parts[0], parts[1], comment)
    return gm


def _unquote(s: str) -> str:
    return s[1:-1] if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"`" else s


def _directive(gm: GoMod, verb: str, rest: str, comment: str) -> None:
    toks = [_unquote(t) for t in rest.split()]
    if verb == "module" and toks:
        gm.module = toks[0]
    elif verb == "go" and toks:
        gm.go = toks[0]
    elif verb == "toolchain" and toks:
        gm.toolchain = toks[0]
    elif verb == "require" and len(toks) >= 2:
        gm.requires.append(Require(toks[0], toks[1], "indirect" in comment.split(";")[0].split()))
    elif verb == "replace" and "=>" in toks:
        i = toks.index("=>")
        old, new = toks[:i], toks[i + 1:]
        key = f"{old[0]}@{old[1]}" if len(old) > 1 else old[0]
        gm.replaces[key] = (new[0], new[1] if len(new) > 1 else "")
    elif verb == "exclude" and len(toks) >= 2:
        gm.excludes.append((toks[0], toks[1]))


def parse_gosum(text: str) -> dict[tuple[str, str], str]:
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and not parts[1].endswith("/go.mod"):
            out[(parts[0], parts[1])] = parts[2]
    return out


def load(module_dir: str | Path) -> GoMod | None:
    d = Path(module_dir)
    f = d / "go.mod"
    if not f.is_file():
        return None
    gm = parse_gomod(f.read_text(errors="replace"))
    s = d / "go.sum"
    if s.is_file():
        gm.sums = parse_gosum(s.read_text(errors="replace"))
    return gm


def golang_purl(path: str, version: str | None) -> str:
    from urllib.parse import quote
    parts = path.split("/")
    ns, name = "/".join(parts[:-1]), parts[-1]
    q = lambda s: quote(s, safe="")  # noqa: E731
    base = f"pkg:golang/{'/'.join(q(x) for x in ns.split('/'))}/{q(name)}" if ns else f"pkg:golang/{q(name)}"
    return base + (f"@{q(version)}" if version and version != "(devel)" else "")
