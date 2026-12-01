# o5gbom: linked CycloneDX BOMs + VEX for Open5GS and free5GC

`o5gbom` describes a 5G core (**Open5GS** or **free5GC v3/v4**) as a **set of CycloneDX 1.6 BOMs
connected with BOM-Link**, plus **VEX at three levels**. It reads what is actually there: the meson
build graph or Go modules, ELF binaries and Go build info, dpkg/apk databases, container layers, and
the NF configs. Nothing is hand-maintained. The product is detected from `--src`; force it with `--product`.

```
                     ┌──────────────────────┐   ┌──────────────┐
                     │ source.cdx.json      │──▶│ webui.cdx    │  npm lockfile
 meson.build graph ─▶│ NFs, libogs*, ext    │   └──────────────┘
 vendored headers    │ deps, subprojects,   │◀──────────────┐
                     │ vendored/generated   │               │ BOM-Link (per NF / lib)
                     └──────────────────────┘               │
                                ▲                ┌──────────┴────────────┐
                                │                │ artifact-*.cdx.json    │  .deb set / rootfs / image
                                │                │ packages, ELF files,   │  DT_NEEDED graph, imported
                                │                │ runtime closure        │  symbols, hardening, hashes
                                │                └──────────▲────────────┘
                                │                           │ implemented-by
                     ┌──────────┴───────────┐   ┌───────────┴───────────┐
                     │ vex-product          │   │ deployment.cdx.json    │  services (SaaSBOM-style):
                     │ vex-artifact-*       │──▶│ endpoints, trustZone,  │  endpoints, auth, x-trust-
                     │ vex-deployment       │   │ data flows, deps       │  boundary, classified flows
                     └──────────────────────┘   └────────────────────────┘
```

Every BOM gets a stable `serialNumber` per subject. Its `version` is bumped automatically when the
content changes, using a small state file. A BOM-Link (`urn:cdx:<serial>/<version>#<bom-ref>`)
therefore always points at the exact inventory it was written against. `o5gbom validate` reports
stale links.

## Install

```bash
pip install .                # Python >= 3.10, PyYAML
pip install '.[validate]'    # + jsonschema for CycloneDX 1.6 schema validation (recommended)
pip install '.[zstd]'        # only for zstd-compressed .deb / image layers on Python < 3.14 without the zstd CLI
```

## Quick start (free5GC v4.2)

```bash
o5gbom all --src ~/free5gc --resolve-tags \
  --rootfs ~/free5gc --name free5gc-host \
  --config ~/free5gc/config --policy examples/policy-free5gc.yaml --exclude n3iwf,tngf \
  --osv --nvd --nvd-api-key "$NVD_API_KEY" \
  -o out/
```

- `--rootfs` may be a host root (`/`), the checkout itself (binaries in `bin/`), or use `--image` for a container image.
- `--resolve-tags` maps NF submodule commits to tags with `git ls-remote`. You only need it when the checkout has no tags (e.g. shallow clones).

## Quick start (Open5GS)

```bash
# everything in one go
o5gbom all --src ~/open5gs \
  --deb ./debs/open5gs*_amd64.deb --resolve-root / \
  --image open5gs-sa.tar  \
  --config /etc/open5gs --fd-dir /etc/freeDiameter \
  --policy examples/policy.yaml --exclude mme,sgwc,sgwu,hss,pcrf \
  --nvd --nvd-api-key "$NVD_API_KEY" \
  -o out/

o5gbom validate out/*.cdx.json     # schema + BOM-Link resolution across the set
```

Output: `source`, `webui`, `artifact-*`, `deployment`, `vex-product`, `vex-artifact-*`, `vex-deployment`
(`*.cdx.json`), plus `index.json` (serials and BOM-Links) and `report.md` (a readable summary).

Every layer can also be generated on its own and linked to existing BOMs:

```bash
o5gbom source     --src ~/open5gs -o source.cdx.json --webui-out webui.cdx.json
o5gbom artifact   --image-ref docker.io/gradiant/open5gs:2.7.6 --source-bom source.cdx.json -o image.cdx.json
o5gbom artifact   --rootfs / --source-bom source.cdx.json -o host.cdx.json --closure-only
o5gbom deployment --config /etc/open5gs --policy site.yaml --artifact-bom image.cdx.json \
                  --source-bom source.cdx.json -o deployment.cdx.json
o5gbom vex        --source-bom source.cdx.json --artifact-bom image.cdx.json \
                  --deployment-bom deployment.cdx.json --nvd -o vex/
```

## What each layer contains

**Source SBOM** (`lifecycle: pre-build`)
- Comes from a static, tolerant parse of every `meson.build`, without running meson.
- One `application` per NF daemon (`o5g:nf:amf`). Each NF's private static libraries are folded into it.
- One `library` per `libogs*`, with a transitively reduced `dependencies` graph. A PFCP library bug
  therefore maps to exactly SMF/UPF/SGW-C/SGW-U.
- External `dependency()` / `find_library()` entries carry the version constraint and the CPE product.
- Subprojects come from the `.wrap` files, with fork `pedigree` (freeDiameter, libtins, prometheus-client-c, usrsctp).
- **Vendored code is detected from licence headers**: asn1c skeletons, FreeBSD ipfw, cJSON (with its exact
  version and CPE), OpenSSL/APR/GmSSL/hostap-derived crypto, freeDiameter-derived code. It is nested
  under the library that embeds it. Files with both an upstream and an Open5GS header are counted as "modified".
- asn1c-generated NGAP/S1AP code is recorded with its generator version and ASN.1 source.

**WebUI SBOM**: npm `package-lock.json` (v1-v3), purls, hashes from `integrity`, and the dependency tree.
devDependencies are left out unless you pass `--webui-dev`.

**Artifact SBOM** (`.deb` set, root filesystem, `docker save` archive or OCI layout, or `--image-ref` via docker/podman)
- Lists every package, with its purl (`pkg:deb/ubuntu/...?distro=ubuntu-24.04`), source package, upstream version and CPE.
- Each Open5GS ELF (daemons, `libogs*`, `libfd*`, `.fdx` plugins) is nested under its owning package with
  SHA-256, build-id, DT_NEEDED, RELRO/NX/PIE/stack-protector/FORTIFY, and a **BOM-Link to its source-SBOM counterpart**.
- **Runtime closure**: the DT_NEEDED graph is resolved inside the image (chroot-safe symlink handling,
  `ld.so.conf`, merged `/usr`). Each third-party package records:
  - `o5g:used-by-nf`: the NFs that load it, transitively.
  - `o5g:imported-symbol`: the exact library API that Open5GS imports from it.
- Layer whiteouts and opaque directories are honoured, and extraction refuses path traversal.

**Deployment BOM** (`services`, SaaSBOM-style, `lifecycle: operations`)
- One service per configured NF instance. Open5GS ≥ 2.7 YAML is supported, plus the older list format. freeDiameter `.conf` files are parsed too.
- `endpoints` (`sctp://…:38412`, `udp://…:8805`, `https://…:7777`, `diameter://…`), `trustZone`,
  `authenticated` (mTLS / Diameter TLS), `x-trust-boundary`.
- Classified `data` flows, with source/destination as BOM-Links: SBI, N2/NGAP, N4/PFCP, GTP-C/U, Diameter,
  MongoDB (subscriber keys K/OPc are `restricted`), N32, RAN → AMF/UPF, UPF → data network.
- `dependencies` between services come from client config (NRF/SCP URIs, PFCP/GTP-C peers, Diameter ConnectPeer, `db_uri`).
  Peers that are not deployed become external services. Database credentials are never copied into the BOM.
- Each service links to the artifact component that implements it and to the source NF.
- Zones come from the policy file: CIDR → zone, a default zone per interface, and loopback = `host-local`.
  Use `--exclude/--include` or `--systemd-root` (enabled units) to say what actually runs.

## free5GC specifics

free5GC is a Go multi-repo. Every NF (`NFs/*`, `webconsole`) is its own Go module with its own tag.
Shared first-party modules (`openapi`, `nas`, `ngap`, `pfcp`, `util`, `aper`, `sctp`, `go-gtp5gnl`, `ike`, …)
are pinned **per NF** and do differ in practice. In v4.2.3, for example, AMF uses `openapi v1.2.5-0.2026…` while
the other NFs use `v1.2.4`. The WebConsole also links older `smf v1.4.3` and `chf v1.2.2` modules.

| Layer | What is recorded |
|---|---|
| source | Umbrella release (`free5gc:free5gc` CPE). NF modules with versions from the submodule tag (exact tag, then `ls-remote`, then a Go pseudo-version). Every Go module from each NF's `go.mod`/`go.sum` (h1 sum, direct/indirect per NF, `replace`). WebConsole frontend (Yarn Berry/v1 or npm lock). The gtp5g kernel module as a required device driver. |
| artifact | NF binaries are found by **Go build info**, not by file name: main module, every linked module with its h1 sum, Go toolchain version (`stdlib`), and `-ldflags` (`util/version.VERSION`, `COMMIT_HASH`). The commit stamp is matched to the source NF to recover its tag. Also: `gtp5g.ko` (version from `.modinfo`), apk/dpkg packages, and BOM-Links to the source modules. |
| deployment | `*cfg.yaml` files: SBI (scheme, binding address, NRF `oauth`, so OAuth2 counts as authenticated), AMF NGAP, SMF PFCP plus UPF nodes, UPF PFCP/GTP-U plus DNN, N3IWF/TNGF IKEv2 (500/4500), NWu NAS, RADIUS, GTP-U towards the AMF, CHF Diameter (ABMF/Rf) and CGF FTP, WebConsole UI and billing FTP, MongoDB. `*.test*.yaml` files are skipped. |

Vulnerability data for free5GC comes from **OSV** (`--osv` / `--osv-file Go-all.zip`; exact Go module and
semver, including the Go stdlib) and **NVD** (vendor `free5gc`, which mixes umbrella CPEs like
`free5gc:free5gc:4.0.1` and per-module CPEs like `free5gc:amf ≤ 1.4.1`). Records are merged by CVE alias.
An affected *module* is mapped to every NF that links it (artifact build info, or `go.mod` at source).
Deployment states come from the artifact the service is implemented by. Text heuristics run only when a
record has no OSV/CPE data: a mentioned version ≥ 3 is read as an umbrella release, otherwise as an NF module version.
For Go call-graph reachability of the listed vulnerable symbols, complement this with `govulncheck -mode=binary`.

## VEX logic

Vulnerability data comes from the **NVD CVE API 2.0** (`--nvd`, optional key via `--nvd-api-key` or
`NVD_API_KEY`), from offline files in NVD 2.0 JSON format (`--cve-file`), or both.
- The client enforces NVD's rolling limits (5 requests / 30 s without a key, 50 with one), pages with
  `startIndex`, retries 403/429/5xx with backoff (honouring `Retry-After`), and caches responses
  (`~/.cache/o5gbom/nvd`, 24 h; use `--nvd-offline` to run from the cache only).
- `o5gbom nvd-fetch --product open5gs:open5gs -o nvd.json` saves data for air-gapped use.

Open5GS CVEs are collected by CPE (`open5gs:open5gs`) **and** by keyword. Many recent Open5GS CVEs
have no NVD CPE data yet; for those, the version range is taken from the description text ("up to X",
"before Y", "upgrading to Z") and the basis is stated in the VEX `detail`.
CVE → code scope comes from file paths (`src/sgwc/…`, `lib/pfcp/…`), function prefixes (`smf_gx_…`,
`ogs_pfcp_…`, `gmm_…`) and NF names. A library hit is expanded through the source graph to every NF
that links that library. Interfaces (NGAP, PFCP, GTP-C, Diameter, SBI…) are inferred the same way.

| Layer | Question | Typical statements |
|---|---|---|
| product → source SBOM | Is this Open5GS version / code affected? | `exploitable` (in range, `response: update`, fix recommendation), `resolved` (outside range), `in_triage` (no version data). Also covers vendored code with a CPE (cJSON). |
| artifact → artifact SBOM | Is the vulnerable code shipped? | `not_affected / code_not_present` (e.g. an MME CVE in an SA-only image); `in_triage` when a distro revision may carry a backport; third-party libraries in the runtime closure, with symbol-import evidence |
| deployment → deployment BOM | Is it running and reachable? | `not_affected / requires_configuration` (NF not deployed, or the vulnerable interface is not configured), `not_affected / protected_at_perimeter` (all relevant endpoints are in zones you list as `protected_zones`), otherwise `exploitable` with the exposed endpoints and zones |

`--trust-symbol-reachability` changes one rule. A third-party CVE becomes `not_affected / code_not_reachable`
when it names functions that no Open5GS ELF imports. This is a heuristic, since internal library paths
may still reach the code, so it is off by default and the evidence is always written into `detail`.

## Policy file

See `examples/policy.yaml`. Keep `protected_zones` honest: it is the only input that lets the tool claim
`protected_at_perimeter`.

## Limitations

- The meson graph comes from static analysis. Both branches of `if` blocks are kept, and conditional targets are flagged `o5g:conditional`.
- CVE → NF/interface mapping is heuristic. The evidence behind each statement is written into `analysis.detail`; review `exploitable`/`in_triage` items before publishing VEX.
- The package → CPE table (`o5gbom/cpemap.py`) is best-effort. Extend it with `--cpe-map`. For full OS-package vulnerability coverage, also run a distro-aware scanner (Trivy/Grype); both consume these SBOMs and CycloneDX VEX.
- Deployment input is Open5GS/freeDiameter config or free5GC `*cfg.yaml`. Kubernetes/Helm/Compose topologies are not parsed (pin services to images with `--service-artifact NF=artifact.cdx.json`).
- free5GC source SBOMs flatten each NF's `go.mod` (direct + indirect) into one level. The exact compiled set is in the artifact SBOM (Go build info).
- RPM databases are not read (dpkg and apk are).

## Tests

```bash
pip install '.[test]' && pytest -q
```

The tests cover the parsers, version, semver and range logic, mock NVD and OSV servers (paging, rate limit,
retries, cache), and end-to-end runs on:
- a synthetic Open5GS tree with compiled NF binaries;
- a miniature free5GC tree: nested git repos with tags, plus Go binaries with genuine build info. These are
  built offline against stand-in modules from a `file://` GOPROXY; this needs a Go toolchain, otherwise the
  tests are skipped.
`tests/fixtures/nvd-sample.json` mixes real Open5GS CVE records with clearly marked synthetic
`O5GBOM-TEST-*` records that exercise the "affected" paths.
