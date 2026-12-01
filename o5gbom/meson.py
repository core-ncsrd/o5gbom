"""A small, tolerant parser for meson.build files.

It does not execute meson. It builds an AST for each statement, records every
assignment and every build target, and then resolves the dependency graph
symbolically across the whole tree. Assignments made in different branches of
an ``if`` are unioned, which over-approximates (alternatives are kept and marked).
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path


# ----------------------------------------------------------------------------- lexer
_TOKEN_RE = re.compile(r"""
    (?P<ws>[ \t\r\f]+|\\\n)
  | (?P<comment>\#[^\n]*)
  | (?P<nl>\n)
  | (?P<mstr>f?'''(?:.|\n)*?''')
  | (?P<str>f?'(?:\\.|[^'\\\n])*')
  | (?P<num>0x[0-9a-fA-F]+|0o[0-7]+|0b[01]+|\d+)
  | (?P<id>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<op>\+=|==|!=|<=|>=|[()\[\]{},:.=+\-*/%<>?])
""", re.X)

KEYWORDS_BLOCK = {"if", "elif", "else", "endif", "foreach", "endforeach", "break", "continue"}


@dataclass
class Tok:
    kind: str
    val: str
    line: int


def tokenize(src: str) -> list[Tok]:
    toks: list[Tok] = []
    depth = 0
    pos, line = 0, 1
    while pos < len(src):
        m = _TOKEN_RE.match(src, pos)
        if not m:
            pos += 1  # skip unknown char
            continue
        kind = m.lastgroup
        val = m.group(kind)
        if kind in ("mstr", "str"):
            fmt = val.startswith("f")
            body = val[1:] if fmt else val
            body = body[3:-3] if kind == "mstr" else body[1:-1]
            if kind == "str":
                body = body.replace("\\'", "'").replace("\\n", "\n").replace("\\\\", "\\")
            toks.append(Tok("str", body, line))
        elif kind == "num":
            toks.append(Tok("num", val, line))
        elif kind == "id":
            toks.append(Tok("id", val, line))
        elif kind == "op":
            if val in "([{":
                depth += 1
            elif val in ")]}":
                depth = max(0, depth - 1)
            toks.append(Tok("op", val, line))
        elif kind == "nl" and depth == 0:
            if toks and toks[-1].kind != "nl":
                toks.append(Tok("nl", "", line))
        line += val.count("\n")
        pos = m.end()
    toks.append(Tok("nl", "", line))
    toks.append(Tok("eof", "", line))
    return toks


# ----------------------------------------------------------------------------- parser
Node = tuple  # ('str', s) | ('id', n) | ('list', [..]) | ('call', name, args, kw) | ('mcall', obj, name, args, kw) | ...


class ParseError(Exception):
    pass


class Parser:
    def __init__(self, toks: list[Tok]):
        self.t = toks
        self.i = 0

    def peek(self, k: int = 0) -> Tok:
        return self.t[min(self.i + k, len(self.t) - 1)]

    def next(self) -> Tok:
        tok = self.t[self.i]
        self.i += 1
        return tok

    def accept(self, kind: str, val: str | None = None) -> Tok | None:
        tok = self.peek()
        if tok.kind == kind and (val is None or tok.val == val):
            self.i += 1
            return tok
        return None

    def expect(self, kind: str, val: str | None = None) -> Tok:
        tok = self.accept(kind, val)
        if not tok:
            p = self.peek()
            raise ParseError(f"line {p.line}: expected {val or kind}, got {p.val!r}")
        return tok

    def skip_line(self) -> None:
        while self.peek().kind not in ("nl", "eof"):
            self.i += 1
        self.accept("nl")

    # statements -------------------------------------------------------------
    def statements(self):
        """Yield ('assign', name, op, node, line) or ('expr', node, line)."""
        while self.peek().kind != "eof":
            if self.accept("nl"):
                continue
            tok = self.peek()
            if tok.kind == "id" and tok.val in KEYWORDS_BLOCK:
                self.next()
                if tok.val in ("if", "elif", "foreach"):
                    yield ("block", tok.val, tok.line)
                else:
                    yield ("block", tok.val, tok.line)
                self.skip_line()
                continue
            start = self.i
            try:
                if tok.kind == "id" and self.peek(1).kind == "op" and self.peek(1).val in ("=", "+="):
                    name = self.next().val
                    op = self.next().val
                    node = self.expr()
                    yield ("assign", name, op, node, tok.line)
                else:
                    node = self.expr()
                    yield ("expr", node, tok.line)
                if self.peek().kind not in ("nl", "eof"):
                    raise ParseError(f"line {self.peek().line}: trailing {self.peek().val!r}")
            except ParseError as e:
                self.i = start
                self.skip_line()
                yield ("error", str(e), tok.line)

    # expressions ------------------------------------------------------------
    def expr(self) -> Node:
        cond = self.or_expr()
        if self.accept("op", "?"):
            a = self.expr()
            self.expect("op", ":")
            b = self.expr()
            return ("ternary", cond, a, b)
        return cond

    def or_expr(self) -> Node:
        n = self.and_expr()
        while self.accept("id", "or"):
            n = ("binop", "or", n, self.and_expr())
        return n

    def and_expr(self) -> Node:
        n = self.cmp_expr()
        while self.accept("id", "and"):
            n = ("binop", "and", n, self.cmp_expr())
        return n

    def cmp_expr(self) -> Node:
        n = self.add_expr()
        while True:
            tok = self.peek()
            if tok.kind == "op" and tok.val in ("==", "!=", "<", ">", "<=", ">="):
                self.next()
                n = ("binop", tok.val, n, self.add_expr())
            elif tok.kind == "id" and tok.val == "in":
                self.next()
                n = ("binop", "in", n, self.add_expr())
            elif tok.kind == "id" and tok.val == "not" and self.peek(1).kind == "id" and self.peek(1).val == "in":
                self.next(); self.next()
                n = ("binop", "not in", n, self.add_expr())
            else:
                return n

    def add_expr(self) -> Node:
        n = self.mul_expr()
        while self.peek().kind == "op" and self.peek().val in ("+", "-"):
            op = self.next().val
            n = ("binop", op, n, self.mul_expr())
        return n

    def mul_expr(self) -> Node:
        n = self.unary()
        while self.peek().kind == "op" and self.peek().val in ("*", "/", "%"):
            op = self.next().val
            n = ("binop", op, n, self.unary())
        return n

    def unary(self) -> Node:
        if self.accept("id", "not"):
            return ("unop", "not", self.unary())
        if self.accept("op", "-"):
            return ("unop", "-", self.unary())
        return self.postfix()

    def postfix(self) -> Node:
        n = self.atom()
        while True:
            if self.peek().kind == "op" and self.peek().val == "(":
                self.next()
                args, kw = self.arglist(")")
                if n[0] != "id":
                    raise ParseError("call on non-identifier")
                n = ("call", n[1], args, kw)
            elif self.peek().kind == "op" and self.peek().val == ".":
                self.next()
                name = self.expect("id").val
                if self.accept("op", "("):
                    args, kw = self.arglist(")")
                    n = ("mcall", n, name, args, kw)
                else:
                    n = ("attr", n, name)
            elif self.peek().kind == "op" and self.peek().val == "[":
                self.next()
                idx = self.expr()
                self.expect("op", "]")
                n = ("index", n, idx)
            else:
                return n

    def arglist(self, close: str):
        args: list[Node] = []
        kw: dict[str, Node] = {}
        while not self.accept("op", close):
            if self.peek().kind == "id" and self.peek(1).kind == "op" and self.peek(1).val == ":":
                key = self.next().val
                self.next()
                kw[key] = self.expr()
            else:
                args.append(self.expr())
            if not self.accept("op", ","):
                self.expect("op", close)
                break
        return args, kw

    def atom(self) -> Node:
        tok = self.next()
        if tok.kind == "str":
            return ("str", tok.val)
        if tok.kind == "num":
            return ("num", tok.val)
        if tok.kind == "id":
            if tok.val in ("true", "false"):
                return ("bool", tok.val == "true")
            return ("id", tok.val)
        if tok.kind == "op" and tok.val == "(":
            n = self.expr()
            self.expect("op", ")")
            return n
        if tok.kind == "op" and tok.val == "[":
            items, _ = self.arglist("]")
            return ("list", items)
        if tok.kind == "op" and tok.val == "{":
            items = []
            while not self.accept("op", "}"):
                k = self.expr()
                self.expect("op", ":")
                v = self.expr()
                items.append((k, v))
                if not self.accept("op", ","):
                    self.expect("op", "}")
                    break
            return ("dict", items)
        raise ParseError(f"line {tok.line}: unexpected {tok.val!r}")


# ----------------------------------------------------------------------------- model
TARGET_FUNCS = {"library", "static_library", "shared_library", "both_libraries", "executable"}


@dataclass
class Target:
    key: str              # "<dir>:<name>"
    func: str
    name: str
    dir: str              # source dir relative to project root
    deps: list = field(default_factory=list)   # AST nodes (dependencies/link_with/link_whole)
    install: bool = False
    line: int = 0
    conditional: bool = False         # defined inside an if/foreach block


@dataclass(frozen=True)
class External:
    kind: str                         # 'pkgconfig' | 'library' | 'subproject'
    name: str
    constraint: str | None = None
    required: bool = True
    fallback: str | None = None       # subproject named in fallback:
    dep_name: str | None = None       # dependency name inside a subproject

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.name}"


@dataclass
class Project:
    root: Path
    name: str = ""
    version: str = ""
    license: str = ""
    targets: dict[str, Target] = field(default_factory=dict)
    env: dict[str, list[Node]] = field(default_factory=dict)
    env_dir: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    node_index: dict[int, str] = field(default_factory=dict)
    _memo: dict[str, frozenset] = field(default_factory=dict, repr=False)

    # --------------------------------------------------------------- resolution
    def resolve(self, node: Node, seen: frozenset = frozenset()) -> set:
        """Return a set of Target keys (str) and External objects referenced by ``node``."""
        out: set = set()
        if node is None:
            return out
        kind = node[0]
        if kind == "id":
            name = node[1]
            if name in seen:
                return out
            if name in self._memo:
                return set(self._memo[name])
            for n in self.env.get(name, []):
                out |= self.resolve(n, seen | {name})
            if not seen:
                self._memo[name] = frozenset(out)
        elif kind == "list":
            for n in node[1]:
                out |= self.resolve(n, seen)
        elif kind == "binop" and node[1] == "+":
            out |= self.resolve(node[2], seen) | self.resolve(node[3], seen)
        elif kind == "ternary":
            out |= self.resolve(node[2], seen) | self.resolve(node[3], seen)
        elif kind == "call":
            fname, args, kw = node[1], node[2], node[3]
            if fname in TARGET_FUNCS:
                tgt = self._target_for(node)
                if tgt:
                    out.add(tgt)
            elif fname == "dependency":
                ext = self._external_dep(args, kw)
                if ext:
                    out.add(ext)
            elif fname == "subproject" and args and args[0][0] == "str":
                out.add(External("subproject", args[0][1]))
            elif fname == "declare_dependency":
                for k in ("link_with", "link_whole", "dependencies"):
                    out |= self.resolve(kw.get(k), seen)
        elif kind == "mcall":
            obj, mname, args, kw = node[1], node[2], node[3], node[4]
            if mname == "find_library" and args and args[0][0] == "str":
                req = _bool_kw(kw.get("required"), True)
                out.add(External("library", args[0][1], required=req))
            elif mname == "subproject" and args and args[0][0] == "str":
                out.add(External("subproject", args[0][1]))
            elif mname in ("dependency", "get_variable", "get_dependency"):
                for o in self.resolve(obj, seen):
                    if isinstance(o, External) and o.kind == "subproject":
                        dep = args[0][1] if args and args[0][0] == "str" else None
                        out.add(External("subproject", o.name, dep_name=dep))
            elif mname in ("partial_dependency", "as_link_whole", "as_system"):
                out |= self.resolve(obj, seen)
        return out

    def _target_for(self, call: Node) -> str | None:
        return self.node_index.get(id(call))

    @staticmethod
    def _external_dep(args, kw) -> External | None:
        if not args or args[0][0] != "str":
            return None
        name = args[0][1]
        constraint = None
        v = kw.get("version")
        if v is not None:
            if v[0] == "str":
                constraint = v[1]
            elif v[0] == "list":
                constraint = ",".join(x[1] for x in v[1] if x[0] == "str")
        fb = kw.get("fallback")
        fallback = None
        if fb is not None:
            if fb[0] == "str":
                fallback = fb[1]
            elif fb[0] == "list" and fb[1] and fb[1][0][0] == "str":
                fallback = fb[1][0][1]
        return External("pkgconfig", name, constraint, _bool_kw(kw.get("required"), True), fallback)

    def target_deps(self, key: str) -> tuple[set[str], set[External]]:
        t = self.targets[key]
        internal, external = set(), set()
        for node in t.deps:
            for r in self.resolve(node):
                if isinstance(r, External):
                    external.add(r)
                elif r != key:
                    internal.add(r)
        return internal, external


def _bool_kw(node, default: bool) -> bool:
    if node is None:
        return default
    if node[0] == "bool":
        return node[1]
    return False  # e.g. required: get_option(...) -> treat as optional


def _str_kw(node) -> str | None:
    return node[1] if node is not None and node[0] == "str" else None


def _walk_calls(node: Node):
    """Yield every call/mcall node inside ``node`` (pre-order)."""
    if not isinstance(node, tuple) or not node:
        return
    kind = node[0]
    if kind in ("call", "mcall"):
        yield node
    for child in node[1:]:
        if isinstance(child, tuple):
            yield from _walk_calls(child)
        elif isinstance(child, list):
            for c in child:
                if isinstance(c, tuple) and c and isinstance(c[0], str):
                    yield from _walk_calls(c)
                elif isinstance(c, tuple):  # dict items (k, v)
                    for cc in c:
                        yield from _walk_calls(cc)
        elif isinstance(child, dict):
            for c in child.values():
                yield from _walk_calls(c)


DEFAULT_EXCLUDES = ("tests", "subprojects", "webui", "misc", "docs", "build", "vagrant", "docker")


def parse_project(root: str | os.PathLike, excludes: tuple[str, ...] = DEFAULT_EXCLUDES) -> Project:
    root = Path(root).resolve()
    proj = Project(root=root)
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel = Path(dirpath).relative_to(root)
        if rel.parts and (rel.parts[0] in excludes or rel.parts[0].startswith(("obj-", "."))):
            dirnames[:] = []
            continue
        dirnames.sort()
        if "meson.build" in filenames:
            files.append(Path(dirpath) / "meson.build")
    for f in files:
        rel_dir = str(f.parent.relative_to(root)) if f.parent != root else "."
        proj.files.append(str(f.relative_to(root)))
        _parse_file(proj, f, rel_dir)
    return proj


def _parse_file(proj: Project, path: Path, rel_dir: str) -> None:
    src = path.read_text(errors="replace")
    p = Parser(tokenize(src))
    depth = 0
    for st in p.statements():
        if st[0] == "error":
            proj.errors.append(f"{path.relative_to(proj.root)}:{st[1]}")
            continue
        if st[0] == "block":
            if st[1] in ("if", "foreach"):
                depth += 1
            elif st[1] in ("endif", "endforeach"):
                depth = max(0, depth - 1)
            continue
        node = st[3] if st[0] == "assign" else st[1]
        line = st[-1]
        for call in _walk_calls(node):
            if call[0] == "call" and call[1] == "project" and rel_dir == ".":
                args, kw = call[2], call[3]
                if args and args[0][0] == "str":
                    proj.name = args[0][1]
                proj.version = _str_kw(kw.get("version")) or proj.version
                lic = kw.get("license")
                proj.license = _str_kw(lic) or (
                    " AND ".join(x[1] for x in lic[1] if x[0] == "str") if lic and lic[0] == "list" else proj.license)
            if call[0] == "call" and call[1] in TARGET_FUNCS and call[2] and call[2][0][0] == "str":
                name = call[2][0][1]
                kw = call[3]
                key = f"{rel_dir}:{name}"
                t = Target(key=key, func=call[1], name=name, dir=rel_dir,
                           deps=[kw[k] for k in ("dependencies", "link_with", "link_whole") if k in kw],
                           install=_bool_kw(kw.get("install"), False), line=line, conditional=depth > 0)
                t._node = call  # type: ignore[attr-defined]  (keeps the AST alive for id())
                proj.targets[key] = t
                proj.node_index[id(call)] = key
        if st[0] == "assign":
            name, op = st[1], st[2]
            if op == "=":
                proj.env.setdefault(name, []).append(node)
            else:
                proj.env.setdefault(name, []).append(node)
            proj.env_dir.setdefault(name, rel_dir)


# ----------------------------------------------------------------------------- wraps
def parse_wraps(root: str | os.PathLike) -> list[dict]:
    """Parse subprojects/*.wrap (ini-like)."""
    out = []
    sp = Path(root) / "subprojects"
    if not sp.is_dir():
        return out
    for f in sorted(sp.glob("*.wrap")):
        section, data = None, {"name": f.stem, "file": str(f.relative_to(root))}
        for raw in f.read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";")):
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1]
                if section.startswith("wrap-"):
                    data["wrap_type"] = section[5:]
                continue
            if "=" in line:
                k, v = (x.strip() for x in line.split("=", 1))
                if section and section.startswith("wrap-"):
                    data[k] = v
                elif section == "provide":
                    data.setdefault("provide", {})[k] = v
        out.append(data)
    return out
