"""Build exploited.json from the CISA and EU lists plus NVD's affected versions. The website does the same thing incrementally.

usage: build_feed.py nvd_haskev.json eu_kev_dump.json out.json [extra_nvd.json ...]
"""
import datetime
import json
import sys


def ranges(cve):
    out = set()
    for conf in cve.get("configurations", []):
        for node in conf["nodes"]:
            for m in node["cpeMatch"]:
                if not m["vulnerable"]:
                    continue
                p = m["criteria"].replace("\\:", ";").split(":")
                vendor, product, version, update = p[3], p[4], p[5].replace("\\", ""), p[6].replace("\\", "")
                if version not in ("*", "-"):
                    v = version + (f"-{update}" if update not in ("*", "-") else "")
                    out.add((vendor, product, v, True, v, True))
                    continue
                lo = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                hi = m.get("versionEndIncluding") or m.get("versionEndExcluding")
                out.add((vendor, product, lo, "versionStartIncluding" in m, hi, "versionEndIncluding" in m))
    return [list(r) for r in sorted(out, key=lambda r: tuple(str(x) for x in r))]


def item(cve, eu=None):
    desc = next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")
    added = min(x for x in (cve.get("cisaExploitAdd"), (eu or {}).get("dateAdded")) if x)
    src = [s for s, on in (("cisa", "cisaExploitAdd" in cve), ("eu", "eukev_kev" in (eu or {}).get("sources", []))) if on]
    return {"cve": cve["id"], "euvd": (eu or {}).get("euvdId"), "name": cve.get("cisaVulnerabilityName") or desc[:110], "desc": desc[:600], "added": added,
            "sources": src, "action": cve.get("cisaRequiredAction", "")[:300], "ranges": ranges(cve)}


if __name__ == "__main__":
    nvd = {v["cve"]["id"]: v["cve"] for f in [sys.argv[1], *sys.argv[4:]] for v in json.load(open(f))["vulnerabilities"]}
    eu = {x["cveId"]: x for x in json.load(open(sys.argv[2]))}
    items = sorted((item(nvd[c], eu.get(c)) for c in nvd if c in eu or "cisaExploitAdd" in nvd[c]), key=lambda i: (i["added"], i["cve"]), reverse=True)
    json.dump({"generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "items": items}, open(sys.argv[3], "w"), separators=(",", ":"))
    print(len(items), "items,", sum(1 for i in items if i["sources"] == ["eu"]), "only on the EU list,", len(set(eu) - set(nvd)), "missing from NVD input")
