`nvd-sample.json` is in NVD CVE API 2.0 response format.

* `CVE-*` records mirror real Open5GS / nghttp2 entries (descriptions as published by NVD);
  their CPE configuration blocks are simplified for testing.
* `O5GBOM-TEST-*` records are synthetic and exist only to exercise the "affected" code paths
  against a 2.8.0 build. They are not real vulnerabilities.

`nvd-free5gc.json` (NVD 2.0) and `osv-free5gc.json` (OSV) follow the same convention for free5GC:
`CVE-*` / `GO-2025-4164` mirror published records; `O5GBOM-TEST-F*` / `GO-TEST-F*` are synthetic.
