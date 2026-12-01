"""o5gbom - generate linked CycloneDX BOMs and VEX for Open5GS and free5GC.

Layers produced:
  * source SBOM      - from the Open5GS source tree (meson build graph)
  * webui SBOM       - from webui/package-lock.json
  * artifact SBOMs   - from .deb packages, root filesystems or container images
  * deployment BOM   - CycloneDX services (SaaSBOM-style) from Open5GS configs
  * VEX BOMs         - product, artifact and deployment level

All BOMs reference each other with CycloneDX BOM-Link URNs.
"""

__version__ = "0.2.0"
TOOL_NAME = "o5gbom"
