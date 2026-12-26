"""Read and write component lists: CycloneDX and SPDX JSON in, CycloneDX JSON out."""
import datetime
import re
import urllib.parse
import uuid

from . import __version__


def read(doc):
    out = []
    if doc.get("bomFormat") == "CycloneDX":
        stack = list(doc.get("components", []))
        while stack:
            c = stack.pop()
            stack += c.get("components", [])
            if c.get("name") and c.get("version"):
                out.append({"name": c["name"], "version": str(c["version"])})
    elif "spdxVersion" in doc:
        for p in doc.get("packages", []):
            if p.get("name") and p.get("versionInfo") and p["versionInfo"] != "NOASSERTION":
                out.append({"name": p["name"], "version": p["versionInfo"]})
    else:
        raise ValueError("this is neither a CycloneDX nor an SPDX JSON file")
    return [dict(t) for t in sorted({tuple(sorted(c.items())) for c in out})]


def write(components, product="firmware", version=""):
    root = {"type": "firmware", "name": product, "bom-ref": "root"}
    if version:
        root["version"] = version
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "tools": {"components": [{"type": "application", "name": "fwcheck", "version": __version__}]}, "component": root},
        "components": [{
            "type": "operating-system" if c["name"] == "linux" else "library", "bom-ref": f"{i}-{c['name']}", "name": c["name"], "version": c["version"],
            "purl": f"pkg:generic/{urllib.parse.quote(re.sub(r'[^A-Za-z0-9._+-]', '-', c['name']))}@{urllib.parse.quote(c['version'])}",
            "properties": [{"name": f"fwcheck:{k}", "value": c[k]} for k in ("how", "where") if k in c],
        } for i, c in enumerate(components)],
    }
