Sample output of `o5gbom all` on Open5GS 2.8.0 (commit 5655564), produced with:

* source: the upstream git tree
* artifact 1: the 20 Debian packages built from that tree with `dpkg-buildpackage` (system libraries resolved against an Ubuntu 24.04 root)
* artifact 2: a 5G-SA-only container image (no MME/SGW-C/SGW-U/HSS/PCRF) assembled from those packages
* deployment: the packaged configs in `configs/`, with AMF/UPF/SMF moved onto 10.x networks (SMF SBI on mTLS), `../policy.yaml`
* vulnerability data: `tests/fixtures/nvd-sample.json`. **IDs starting with `O5GBOM-TEST-` are synthetic test records, not real vulnerabilities**; `CVE-*` entries are real.

The WebUI SBOM (~600 KB) is omitted here, so `source.cdx.json` holds one BOM-Link that points outside this folder.
