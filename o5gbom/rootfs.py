"""Root filesystem view: package databases, file ownership, chroot-safe path and soname resolution.

Sources supported:
  * a directory (an extracted container rootfs, or ``/`` of a host)
  * a set of .deb files (extracted into a staging root, package DB taken from their control files)
  * a container image archive (``docker save`` tarball or OCI image layout, dir or tar)
"""
from __future__ import annotations

import glob
import gzip
import io
import json
import lzma
import os
import shutil
import stat
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

SKIP_TOP = {"proc", "sys", "dev", "run", "tmp", "mnt", "media", "home", "root", "srv", "boot", "snap", "lost+found"}


@dataclass
class Package:
    name: str
    version: str
    arch: str = ""
    source: str = ""
    source_version: str = ""
    depends: str = ""
    maintainer: str = ""
    homepage: str = ""
    license: str = ""
    manager: str = "deb"        # deb | apk
    files: list[str] = field(default_factory=list)
    from_file: str | None = None  # .deb path when the package came from a file

    @property
    def key(self) -> str:
        return f"{self.name}:{self.arch}" if self.arch else self.name


def parse_control_paragraphs(text: str) -> list[dict[str, str]]:
    paras, cur, last = [], {}, None
    for line in text.splitlines():
        if not line.strip():
            if cur:
                paras.append(cur)
            cur, last = {}, None
            continue
        if line[0] in " \t" and last:
            cur[last] += "\n" + line.strip()
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            last = k.strip()
            cur[last] = v.strip()
    if cur:
        paras.append(cur)
    return paras


def _pkg_from_control(p: dict[str, str]) -> Package:
    src, src_ver = p.get("Source", ""), ""
    if "(" in src:
        src, src_ver = src.split("(", 1)
        src, src_ver = src.strip(), src_ver.rstrip(")").strip()
    return Package(name=p.get("Package", ""), version=p.get("Version", ""), arch=p.get("Architecture", ""),
                   source=src or p.get("Package", ""), source_version=src_ver or p.get("Version", ""),
                   depends=", ".join(x for x in (p.get("Pre-Depends", ""), p.get("Depends", "")) if x),
                   maintainer=p.get("Maintainer", ""), homepage=p.get("Homepage", ""))


class RootFS:
    def __init__(self, root: str | Path, *, packages: list[Package] | None = None, label: str = ""):
        self.root = Path(root).resolve()
        self.label = label or str(root)
        self.packages: dict[str, Package] = {}
        self.owner: dict[str, str] = {}       # normalized absolute path -> package key
        self.os_release: dict[str, str] = {}
        self._ldpaths: list[str] | None = None
        self._read_os_release()
        if packages is not None:
            for p in packages:
                self._add_pkg(p)
        else:
            self._read_dpkg()
            self._read_apk()

    # ------------------------------------------------------------------ package dbs
    def _add_pkg(self, p: Package) -> None:
        self.packages[p.key] = p
        for f in p.files:
            for alias in _aliases(f):
                self.owner.setdefault(alias, p.key)

    def _read_os_release(self) -> None:
        for cand in ("etc/os-release", "usr/lib/os-release"):
            f = self.safe_path("/" + cand)
            if f and f.is_file():
                for line in f.read_text(errors="replace").splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        self.os_release[k.strip()] = v.strip().strip('"')
                return

    def _read_dpkg(self) -> None:
        status = self.safe_path("/var/lib/dpkg/status")
        if not status or not status.is_file():
            # distroless: /var/lib/dpkg/status.d/*
            sd = self.safe_path("/var/lib/dpkg/status.d")
            paras = []
            if sd and sd.is_dir():
                for f in sorted(sd.iterdir()):
                    if f.is_file() and not f.name.endswith(".md5sums"):
                        paras += parse_control_paragraphs(f.read_text(errors="replace"))
            if not paras:
                return
        else:
            paras = parse_control_paragraphs(status.read_text(errors="replace"))
        info = self.safe_path("/var/lib/dpkg/info")
        for p in paras:
            if "Status" in p and "installed" not in p["Status"].split()[-1:]:
                continue
            pkg = _pkg_from_control(p)
            if not pkg.name:
                continue
            if info and info.is_dir():
                for lf in (info / f"{pkg.name}:{pkg.arch}.list", info / f"{pkg.name}.list"):
                    if lf.is_file():
                        pkg.files = [x for x in lf.read_text(errors="replace").splitlines() if x and x != "/."]
                        break
            self._add_pkg(pkg)

    def _read_apk(self) -> None:
        db = self.safe_path("/lib/apk/db/installed")
        if not db or not db.is_file():
            return
        cur: Package | None = None
        d = ""
        for line in db.read_text(errors="replace").splitlines() + [""]:
            if not line:
                if cur and cur.name:
                    self._add_pkg(cur)
                cur, d = None, ""
                continue
            k, _, v = line.partition(":")
            if cur is None:
                cur = Package(name="", version="", manager="apk")
            if k == "P":
                cur.name = v
            elif k == "V":
                cur.version = v
            elif k == "A":
                cur.arch = v
            elif k == "o":
                cur.source = v
            elif k == "L":
                cur.license = v
            elif k == "D":
                cur.depends = v
            elif k == "F":
                d = "/" + v
            elif k == "R":
                cur.files.append(f"{d}/{v}")

    # ------------------------------------------------------------------ paths
    def safe_path(self, path: str, follow: bool = True) -> Path | None:
        """Map an absolute in-image path to a host path, resolving symlinks *inside* the root."""
        parts = [p for p in PurePosixPath(path).parts if p not in ("/", "")]
        cur = PurePosixPath("/")
        hops = 0
        i = 0
        while i < len(parts):
            part = parts[i]
            i += 1
            if part == ".":
                continue
            if part == "..":
                cur = cur.parent
                continue
            nxt = cur / part
            host = self.root / str(nxt).lstrip("/")
            if host.is_symlink() and (follow or i < len(parts)):
                hops += 1
                if hops > 40:
                    return None
                target = os.readlink(host)
                tparts = [p for p in PurePosixPath(target).parts if p not in ("/",)]
                if target.startswith("/"):
                    cur = PurePosixPath("/")
                parts = tparts + parts[i:]
                i = 0
                continue
            cur = nxt
        return self.root / str(cur).lstrip("/")

    def canonical(self, path: str) -> str:
        p = self.safe_path(path)
        return "/" + str(p.relative_to(self.root)) if p else path

    def owner_of(self, path: str) -> str | None:
        for cand in (path, self.canonical(path)):
            for a in _aliases(cand):
                if a in self.owner:
                    return self.owner[a]
        return None

    def ld_paths(self) -> list[str]:
        if self._ldpaths is not None:
            return self._ldpaths
        paths: list[str] = []

        def read_conf(p: str, depth=0):
            f = self.safe_path(p)
            if not f or not f.is_file() or depth > 5:
                return
            for line in f.read_text(errors="replace").splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                if line.startswith("include"):
                    pat = line.split(None, 1)[1]
                    base = self.safe_path(str(PurePosixPath(pat).parent))
                    if base and base.is_dir():
                        for m in sorted(glob.glob(str(base / PurePosixPath(pat).name))):
                            read_conf("/" + str(Path(m).relative_to(self.root)), depth + 1)
                else:
                    paths.append(line)
        read_conf("/etc/ld.so.conf")
        paths += ["/lib", "/usr/lib", "/lib64", "/usr/lib64", "/usr/local/lib"]
        for d in ("/usr/lib", "/lib"):
            hp = self.safe_path(d)
            if hp and hp.is_dir():
                for c in sorted(hp.iterdir()):
                    if c.is_dir() and c.name.endswith("-linux-gnu"):
                        paths.append(f"{d}/{c.name}")
        seen, out = set(), []
        for p in paths:
            if p not in seen:
                seen.add(p)
                out.append(p)
        self._ldpaths = out
        return out

    def resolve_soname(self, soname: str, origin_dir: str, rpath: list[str], runpath: list[str]) -> str | None:
        def expand(p: str) -> str:
            return p.replace("$ORIGIN", origin_dir).replace("${ORIGIN}", origin_dir)
        search = ([expand(p) for p in rpath] if not runpath else []) + [expand(p) for p in runpath] + self.ld_paths()
        for d in search:
            cand = f"{d.rstrip('/')}/{soname}"
            hp = self.safe_path(cand)
            if hp and hp.is_file():
                return cand
        return None

    def walk_files(self, max_files: int = 2_000_000):
        n = 0
        for dirpath, dirnames, filenames in os.walk(self.root):
            rel = Path(dirpath).relative_to(self.root)
            if not rel.parts:
                dirnames[:] = [d for d in dirnames if d not in SKIP_TOP]
            dirnames.sort()
            for fn in sorted(filenames):
                n += 1
                if n > max_files:
                    return
                yield "/" + str(rel / fn) if rel.parts else "/" + fn, Path(dirpath) / fn


def _aliases(path: str) -> list[str]:
    p = "/" + path.lstrip("/")
    out = [p]
    for pre in ("/lib/", "/bin/", "/sbin/", "/lib64/", "/lib32/"):
        if p.startswith(pre):
            out.append("/usr" + p)
        if p.startswith("/usr" + pre):
            out.append(p[4:])
    return out


# ---------------------------------------------------------------------- .deb files
def _ar_members(data: bytes):
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    off = 8
    while off + 60 <= len(data):
        hdr = data[off:off + 60]
        name = hdr[:16].decode().strip().rstrip("/")
        size = int(hdr[48:58].decode().strip())
        off += 60
        yield name, data[off:off + size]
        off += size + (size & 1)


def _decompress(name: str, blob: bytes) -> bytes:
    if name.endswith(".xz"):
        return lzma.decompress(blob)
    if name.endswith(".gz"):
        return gzip.decompress(blob)
    if name.endswith(".zst"):
        try:
            from compression import zstd  # type: ignore  # Python 3.14+
            return zstd.decompress(blob)
        except ImportError:
            pass
        try:
            import zstandard  # type: ignore
            return zstandard.ZstdDecompressor().decompressobj().decompress(blob)
        except ImportError:
            pass
        if shutil.which("zstd"):
            return subprocess.run(["zstd", "-dc"], input=blob, capture_output=True, check=True).stdout
        raise RuntimeError("zstd-compressed .deb: install python 'zstandard' or the zstd CLI")
    return blob


def _safe_extract(tf: tarfile.TarFile, dest: Path, whiteouts: bool = False) -> None:
    dest = dest.resolve()
    for m in tf.getmembers():
        name = m.name.lstrip("./").lstrip("/")
        if not name or ".." in PurePosixPath(name).parts:
            continue
        base = PurePosixPath(name).name
        if whiteouts and base.startswith(".wh."):
            parent = dest / str(PurePosixPath(name).parent)
            if base == ".wh..wh..opq":
                if parent.is_dir():
                    for c in parent.iterdir():
                        _rm(c)
            else:
                _rm(parent / base[4:])
            continue
        if m.isdev() or m.isfifo():
            continue
        target = dest / name
        # refuse to write through a symlinked parent directory
        try:
            parent_real = target.parent.resolve()
        except OSError:
            continue
        if not str(parent_real).startswith(str(dest)):
            continue
        if target.is_symlink() or (target.exists() and not target.is_dir()):
            _rm(target)
        if m.isdir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if m.issym():
            os.symlink(m.linkname, target)
        elif m.islnk():
            src = dest / m.linkname.lstrip("./").lstrip("/")
            if src.is_file() and str(src.resolve()).startswith(str(dest)):
                shutil.copy2(src, target)
        elif m.isfile():
            fh = tf.extractfile(m)
            if fh is None:
                continue
            with open(target, "wb") as out:
                shutil.copyfileobj(fh, out)
            os.chmod(target, (m.mode & 0o777) | stat.S_IRUSR | stat.S_IWUSR)


def _rm(p: Path) -> None:
    if p.is_symlink() or p.is_file():
        p.unlink(missing_ok=True)
    elif p.is_dir():
        shutil.rmtree(p, ignore_errors=True)


def read_deb(path: str | Path, dest: Path) -> Package:
    """Extract a .deb into ``dest`` (data members only) and return its Package (with file list)."""
    data = Path(path).read_bytes()
    control_text, files = "", []
    for name, blob in _ar_members(data):
        if name.startswith("control.tar"):
            with tarfile.open(fileobj=io.BytesIO(_decompress(name, blob))) as tf:
                for m in tf.getmembers():
                    if m.name.lstrip("./") == "control":
                        control_text = tf.extractfile(m).read().decode(errors="replace")
        elif name.startswith("data.tar"):
            with tarfile.open(fileobj=io.BytesIO(_decompress(name, blob))) as tf:
                files = ["/" + m.name.lstrip("./") for m in tf.getmembers() if not m.isdir()]
                _safe_extract(tf, dest)
    paras = parse_control_paragraphs(control_text)
    if not paras:
        raise ValueError(f"{path}: no control file")
    pkg = _pkg_from_control(paras[0])
    pkg.files = files
    pkg.from_file = str(path)
    return pkg


def rootfs_from_debs(debs: list[str | Path], staging: Path) -> RootFS:
    pkgs = [read_deb(d, staging) for d in debs]
    return RootFS(staging, packages=pkgs, label=f"{len(pkgs)} .deb packages")


# ---------------------------------------------------------------------- images
@dataclass
class ImageMeta:
    ref: str = ""
    config_digest: str = ""
    manifest_digest: str = ""
    repo_tags: list[str] = field(default_factory=list)
    os: str = ""
    architecture: str = ""
    labels: dict = field(default_factory=dict)
    entrypoint: list = field(default_factory=list)
    cmd: list = field(default_factory=list)
    layers: list[str] = field(default_factory=list)


def _open_layer(blob_path: Path) -> tarfile.TarFile:
    with open(blob_path, "rb") as fh:
        magic = fh.read(4)
    if magic[:4] == b"\x28\xb5\x2f\xfd":
        return tarfile.open(fileobj=io.BytesIO(_decompress(".zst", blob_path.read_bytes())))
    return tarfile.open(blob_path, "r:*")


def extract_image(archive: str | Path, dest: Path) -> ImageMeta:
    """Flatten a docker-archive / OCI layout (dir or tar) into ``dest``."""
    archive = Path(archive)
    work = None
    if archive.is_file():
        work = Path(tempfile.mkdtemp(prefix="o5g-img-"))
        with tarfile.open(archive, "r:*") as tf:
            _safe_extract(tf, work)
        base = work
    else:
        base = archive
    meta = ImageMeta(ref=str(archive))
    try:
        if (base / "manifest.json").exists():
            man = json.loads((base / "manifest.json").read_text())[0]
            meta.repo_tags = man.get("RepoTags") or []
            cfg_path = base / man["Config"]
            meta.config_digest = "sha256:" + Path(man["Config"]).name.replace(".json", "").split("/")[-1]
            layer_paths = [base / l for l in man["Layers"]]
            cfg = json.loads(cfg_path.read_text())
        elif (base / "index.json").exists():
            idx = json.loads((base / "index.json").read_text())
            mdesc = idx["manifests"][0]
            blob = lambda d: base / "blobs" / d.split(":")[0] / d.split(":")[1]  # noqa: E731
            m = json.loads(blob(mdesc["digest"]).read_text())
            if "manifests" in m:   # image index -> pick linux/amd64 or first
                pick = next((x for x in m["manifests"] if x.get("platform", {}).get("architecture") == "amd64"),
                            m["manifests"][0])
                mdesc = pick
                m = json.loads(blob(pick["digest"]).read_text())
            meta.manifest_digest = mdesc["digest"]
            meta.repo_tags = [v for k, v in (mdesc.get("annotations") or {}).items()
                              if k == "org.opencontainers.image.ref.name"]
            meta.config_digest = m["config"]["digest"]
            cfg = json.loads(blob(m["config"]["digest"]).read_text())
            layer_paths = [blob(l["digest"]) for l in m["layers"]]
        else:
            raise ValueError(f"{archive}: neither docker-archive (manifest.json) nor OCI layout (index.json)")
        meta.os, meta.architecture = cfg.get("os", ""), cfg.get("architecture", "")
        c = cfg.get("config") or {}
        meta.labels = c.get("Labels") or {}
        meta.entrypoint, meta.cmd = c.get("Entrypoint") or [], c.get("Cmd") or []
        dest.mkdir(parents=True, exist_ok=True)
        for lp in layer_paths:
            meta.layers.append(lp.parent.name if lp.name == "layer.tar" else lp.name)
            with _open_layer(lp) as tf:
                _safe_extract(tf, dest, whiteouts=True)
    finally:
        if work:
            shutil.rmtree(work, ignore_errors=True)
    return meta


def docker_save(ref: str, out: Path) -> Path:
    for tool in ("docker", "podman"):
        if shutil.which(tool):
            subprocess.run([tool, "save", "-o", str(out), ref], check=True)
            return out
    raise RuntimeError("neither docker nor podman found; pass an image archive instead")
