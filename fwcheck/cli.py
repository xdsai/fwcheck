import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.error
import urllib.request

from . import __version__, detect, feed, match, sbom, unpack

SITE = os.environ.get("FWCHECK_SITE", "https://fwcheck.com")
FEW = 5


def cannot_write(target):
    """Says why a result file can't be written, or None. Asked before the scan, so nobody waits for nothing."""
    folder = os.path.dirname(os.path.abspath(target))
    if os.path.isdir(target):
        return f"{target} is a folder"
    if not os.path.isdir(folder):
        return f"there is no folder {folder}"
    if not os.access(target if os.path.exists(target) else folder, os.W_OK):
        return (f"no permission to write {target}. The container runs as user {os.getuid()}. Add --user \"$(id -u):$(id -g)\" right after 'docker run', "
                "or use --json > result.json instead")
    return None


def components_of(path, keep=None):
    """Returns (components, note). note is set when we couldn't see enough to say much."""
    if os.path.isdir(path):
        found, files = detect.scan_tree(path)
        return found, None if len(found) >= FEW else f"only {len(found)} components recognised in {files} files"
    if path.endswith(".json"):
        with open(path) as f:
            return sbom.read(json.load(f)), None
    work = keep or tempfile.mkdtemp(prefix="fwcheck-")
    os.makedirs(work, exist_ok=True)
    try:
        print(f"Unpacking {os.path.basename(path)}. This takes seconds for a small image and several minutes for a big one.", file=sys.stderr)
        tree, done = unpack.unpack(path, work)
        found, files = detect.scan_tree(tree) if os.path.isdir(tree) else ([], 0)
        if not found:
            # a bare image (no file system) can still carry version strings
            one = os.path.join(work, "raw")
            os.makedirs(one, exist_ok=True)
            shutil.copy(path, os.path.join(one, os.path.basename(path)))
            found, _ = detect.scan_tree(one)
        note = None
        if not done:
            note = "unpacking ran out of time, so this list is incomplete"
        elif len(found) < FEW:
            why = "the image looks encrypted or uses a format we can't open" if files < 20 and unpack.looks_encrypted(path) else f"it unpacked to {files} files with few recognisable versions"
            note = f"only {len(found)} components recognised: {why}"
        return found, note
    finally:
        if not keep:
            shutil.rmtree(work, ignore_errors=True)


def text(found, hits, note, generated):
    out = []
    names = sorted({c["name"] for c in found})
    out.append(f"{len(names)} components found")
    for c in found[:60]:
        out.append(f"  {c['name']} {c['version']}")
    if len(found) > 60:
        out.append(f"  ... and {len(found) - 60} more (--sbom FILE writes them all)")
    out.append("")
    if hits:
        out.append(f"{len(hits)} known exploited vulnerabilities match these versions (list from {generated[:10]}):")
        for h in hits:
            fix = f", fixed in {h['fixed_in']}" if h["fixed_in"] else ""
            out.append(f"  {h['cve']}  {h['component']} {h['version']}{fix}  [{'+'.join(h['sources'])}]")
            out.append(f"      {h['name']}")
        if any(h["kernel"] for h in hits):
            out.append("  Kernel matches go by version number only. Your build options and your supplier's patches decide whether the hole is really there.")
        packaged = {(c["name"], c["version"]) for c in found if c["how"] == "package list" and re.search(r"[-+]", c["version"])}
        if any((h["component"], h["version"]) in packaged for h in hits):
            out.append("  Distributions such as Debian and OpenWrt often fix a hole without changing the main version. Check the part after the - or + against their security notes.")
        out.append("  A match means check it, not that your product is proven vulnerable.")
    else:
        out.append(f"No known exploited vulnerability matches the versions we recognised (list from {generated[:10]}).")
    if note:
        out += ["", f"INCOMPLETE: {note}.", "No match here does not mean the firmware is clean. Ask your build team or supplier for an unencrypted image or an SBOM."]
    return "\n".join(out)


def push(args, found):
    token = os.environ.get("FWCHECK_TOKEN")
    body = {"product": args.push, "version": args.release or "", "components": sorted({(c["name"], c["version"]) for c in found})}
    body["components"] = [{"name": n, "version": v} for n, v in body["components"]]
    if args.dry_run:
        print("\nThis is everything --push would send:")
        print(json.dumps(body, indent=1))
        return 0
    if not token:
        print("\n--push needs FWCHECK_TOKEN, from https://fwcheck.com/app", file=sys.stderr)
        return 3
    req = urllib.request.Request(SITE + "/api/v1/push", json.dumps(body).encode(), {"Authorization": f"Bearer {token}", "Content-Type": "application/json", "User-Agent": "fwcheck-cli"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            print(f"\nSent {len(body['components'])} component names and versions. Watching: {json.load(r)['url']}")
        return 0
    except urllib.error.HTTPError as e:
        print(f"\nPush failed ({e.code}): {e.read().decode('utf-8', 'replace')[:300]}", file=sys.stderr)
        return 3


def main(argv=None):
    p = argparse.ArgumentParser(prog="fwcheck", description="List the software inside a firmware image and check it against vulnerabilities known to be exploited. Runs on your machine; the firmware is never uploaded.")
    p.add_argument("path", help="firmware image, unpacked folder, or a CycloneDX/SPDX .json")
    p.add_argument("--sbom", metavar="FILE", help="write the component list as CycloneDX JSON")
    p.add_argument("--json", action="store_true", help="print the result as JSON")
    p.add_argument("--name", default="", help="product name for the SBOM")
    p.add_argument("--release", default="", help="firmware version, for the SBOM and --push")
    p.add_argument("--list", metavar="FILE", help="use a saved copy of exploited.json (for machines without internet)")
    p.add_argument("--keep", metavar="DIR", help="keep the unpacked files here")
    p.add_argument("--push", metavar="PRODUCT", help="send component names and versions to fwcheck.com to be watched")
    p.add_argument("--dry-run", action="store_true", help="with --push: print what would be sent and send nothing")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    if not os.path.exists(a.path):
        p.error(f"no such file: {a.path}. With docker, only the folder after -v is visible, and that is the current one unless you change it")
    if a.sbom and cannot_write(a.sbom):
        p.error(cannot_write(a.sbom))
    try:
        found, note = components_of(a.path, a.keep)
    except (unpack.Missing, unpack.Failed, ValueError) as e:
        print(f"fwcheck: {e}", file=sys.stderr)
        return 2
    try:
        data = feed.load(a.list)
    except OSError as e:
        print(f"fwcheck: could not get the exploited list ({e}). Save https://fwcheck.com/data/exploited.json and pass it with --list.", file=sys.stderr)
        return 2
    hits = match.match(found, data["items"])
    if a.sbom:
        with open(a.sbom, "w") as f:
            json.dump(sbom.write(found, a.name or os.path.basename(a.path), a.release), f, indent=1)
    if a.json:
        print(json.dumps({"components": found, "matches": hits, "incomplete": note, "list_date": data["generated"]}, indent=1))
    else:
        print(text(found, hits, note, data["generated"]))
    if a.push:
        r = push(a, found)
        if r:
            return r
    return 1 if hits else 2 if note else 0


if __name__ == "__main__":
    sys.exit(main())
