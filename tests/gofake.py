"""Build Go binaries with genuine build info (module paths, versions, h1 sums, -ldflags) offline.

Stand-in modules with the requested paths/versions are served from a file:// GOPROXY, so the
resulting binaries look to `go version -m` exactly like real builds of those module graphs.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path


def have_go() -> bool:
    return shutil.which("go") is not None


def _pkg_name(path: str) -> str:
    last = path.rstrip("/").split("/")[-1]
    if re.fullmatch(r"v\d+", last):
        last = path.rstrip("/").split("/")[-2]
    last = re.sub(r"\.v\d+$", "", last)
    return re.sub(r"[^A-Za-z0-9_]", "_", last) or "m"


def add_module(proxy: Path, path: str, version: str) -> None:
    esc = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), path)
    d = proxy / esc / "@v"
    d.mkdir(parents=True, exist_ok=True)
    if (d / f"{version}.zip").exists():
        return
    gomod = f"module {path}\n\ngo 1.21\n"
    pkg = _pkg_name(path)
    (d / f"{version}.mod").write_text(gomod)
    (d / f"{version}.info").write_text(json.dumps({"Version": version, "Time": "2026-05-01T00:00:00Z"}))
    with zipfile.ZipFile(d / f"{version}.zip", "w") as z:
        z.writestr(f"{path}@{version}/go.mod", gomod)
        body = f"package {pkg}\n\nfunc Touch() int {{ return {len(path)} }}\n"
        if path == "github.com/free5gc/util":
            z.writestr(f"{path}@{version}/version/version.go",
                       "package version\n\nvar VERSION, BUILD_TIME, COMMIT_HASH, COMMIT_TIME string\n\n"
                       "func Touch() int { return len(VERSION) }\n")
        z.writestr(f"{path}@{version}/{pkg}.go", body)
    with open(d / "list", "a") as f:
        f.write(version + "\n")


def build_binary(proxy: Path, work: Path, module: str, requires: list[tuple[str, str]], out: Path,
                 ldflags: str = "") -> Path:
    for p, v in requires:
        add_module(proxy, p, v)
    d = work / re.sub(r"[^A-Za-z0-9]", "_", module)
    d.mkdir(parents=True, exist_ok=True)
    req = "\n".join(f"\t{p} {v}" for p, v in requires)
    (d / "go.mod").write_text(f"module {module}\n\ngo 1.21\n\nrequire (\n{req}\n)\n")
    imports, calls = [], []
    for i, (p, _) in enumerate(requires):
        ip = p + "/version" if p == "github.com/free5gc/util" else p
        imports.append(f'\tm{i} "{ip}"')
        calls.append(f"m{i}.Touch()")
    (d / "main.go").write_text("package main\n\nimport (\n\t\"fmt\"\n" + "\n".join(imports) +
                               "\n)\n\nfunc main() { fmt.Println(" + (" + ".join(calls) or "0") + ") }\n")
    env = {**os.environ, "GOTOOLCHAIN": "local", "GOPROXY": f"file://{proxy}", "GOSUMDB": "off",
           "GOMODCACHE": str(proxy.parent / "modcache"), "GOPATH": str(proxy.parent / "gopath"),
           "GOFLAGS": "-mod=mod", "CGO_ENABLED": "0", "GONOSUMCHECK": "1", "GOFLAGS_EXTRA": ""}
    subprocess.run(["go", "mod", "tidy"], cwd=d, env=env, check=True, capture_output=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["go", "build", "-o", str(out)]
    if ldflags:
        cmd += ["-ldflags", ldflags]
    subprocess.run(cmd + ["."], cwd=d, env=env, check=True, capture_output=True)
    os.chmod(out, 0o755)
    return out


def build_kmod(out: Path, version: str = "0.9.14") -> Path | None:
    cc = shutil.which("cc") or shutil.which("gcc")
    if not cc:
        return None
    out.parent.mkdir(parents=True, exist_ok=True)
    src = out.with_suffix(".c")
    src.write_text(
        'static const char a[] __attribute__((section(".modinfo"), used)) = "version=' + version + '";\n'
        'static const char b[] __attribute__((section(".modinfo"), used)) = "license=GPL";\n'
        'static const char c[] __attribute__((section(".modinfo"), used)) = "vermagic=6.8.0-45-generic SMP preempt mod_unload modversions ";\n'
        'static const char d[] __attribute__((section(".modinfo"), used)) = "srcversion=ABCDEF0123456789";\n'
        "int gtp5g_dummy(void){return 0;}\n")
    subprocess.run([cc, "-c", str(src), "-o", str(out)], check=True, capture_output=True)
    src.unlink()
    return out
