Sample output of `o5gbom all` for **free5GC v4.2.3**:

* source: the real upstream tree (all 15 NF submodules; NF versions resolved with `--resolve-tags`)
* artifact: a root filesystem whose NF binaries were built with the real v4.2.3 module pins and free5GC's
  Makefile `-ldflags`, **but against stand-in module contents** (this workspace had no Go module proxy).
  The module paths, versions and build info are genuine; the stand-ins link every first-party module that is
  listed in each go.mod (including indirect ones), so "used-by" lists are wider than for real binaries,
  and the Go toolchain shown is 1.24.7 rather than the 1.26.2 that free5GC requires
* deployment: `configs/` = upstream configs with AMF/NRF/SMF/UPF/WebConsole moved to routed networks, `../policy-free5gc.yaml`
* vulnerability data: `tests/fixtures/nvd-free5gc.json` + `osv-free5gc.json`. **IDs `O5GBOM-TEST-*` / `GO-TEST-*` are synthetic**;
  `CVE-*` and `GO-2025-4164` mirror published records.

The frontend SBOM (webui.cdx.json) is omitted for size.
