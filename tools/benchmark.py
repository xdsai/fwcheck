"""How many parts do we find when the firmware carries no package list?

OpenWrt publishes images together with the truth: their package database. We unpack four of them, ignore that database
the way closed vendor firmware would leave it out, and compare what we find with it. Fails when it gets worse.

    docker run --rm -v "$PWD:/src" -w /src --entrypoint python3 ghcr.io/xdsai/fwcheck tools/benchmark.py
"""
import concurrent.futures as cf
import hashlib
import os
import re
import sys
import tempfile
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from fwcheck import detect, unpack  # noqa: E402

BASE = "https://downloads.openwrt.org/releases/"
IMAGES = [  # path, sha256
    ("23.05.5/targets/ramips/mt7621/openwrt-23.05.5-ramips-mt7621-afoundry_ew1200-squashfs-sysupgrade.bin",
     "6aa586e55c63c979ed0b25002a02c2e3cb98e37e5651622f94b74c997af2a58b"),
    ("22.03.7/targets/ath79/generic/openwrt-22.03.7-ath79-generic-8dev_lima-squashfs-sysupgrade.bin",
     "ffb0d4ae675f1250469f2e32e9b1dfc2979bf4d07bb18ae0dbd4b9e33b6d853e"),
    ("21.02.7/targets/mediatek/mt7622/openwrt-21.02.7-mediatek-mt7622-elecom_wrc-2533gent-squashfs-sysupgrade.bin",
     "87e7de24757c61464e8025948193b69c21c937a8c72feabd336bb1c069dd8d67"),
    ("19.07.10/targets/ipq40xx/generic/openwrt-19.07.10-ipq40xx-generic-asus_rt-ac58u-squashfs-sysupgrade.bin",
     "756ab03b974703af700e46f3ce8fd619409dab5f042066153007c1d73751be41"),
]
# Our name, and the package whose version is the upstream version. OpenWrt's hostapd package carries a date, so it can't be scored.
PARTS = {"busybox": "busybox$", "dnsmasq": "dnsmasq", "dropbear": "dropbear$", "linux": "kernel$", "mbedtls": "libmbedtls", "pppd": "ppp$",
         "zlib": "zlib$", "jansson": "jansson|libjansson", "nftables": "nftables", "iw": "iw$", "iptables": "iptables$|iptables-zz", "musl": "libc$",
         "u-boot": "uboot-envtools", "wolfssl": "libwolfssl"}
AT_LEAST = 30


def upstream(v):
    return re.sub(r"(\.git.*|-.*|~.*)$", "", v)


def one(image):
    path, want = image
    with tempfile.TemporaryDirectory() as tmp:
        fw = os.path.join(tmp, "fw.bin")
        with urllib.request.urlopen(BASE + path, timeout=60) as r, open(fw, "wb") as f:
            f.write(r.read())
        if hashlib.sha256(open(fw, "rb").read()).hexdigest() != want:
            raise SystemExit(f"{path}: checksum differs")
        tree, _ = unpack.unpack(fw, tmp)
        db = {}
        for base, _, files in os.walk(tree):
            for f in files:
                p = os.path.join(base, f)
                if detect.STATUS.search(p):
                    with open(p, errors="replace") as h:
                        db.update(detect.packages(h.read()))
        seen = {(c["name"], c["version"]) for c in detect.scan_tree(tree, package_lists=False)[0]}
    truth = {n: upstream(v) for n, rx in PARTS.items() for q, v in db.items() if re.match(rx, q)}
    right = {n for n, v in truth.items() if (n, v) in seen}
    return path, truth, right, sorted((n, v) for n, v in seen if n in truth and v != truth[n])


if __name__ == "__main__":
    right = total = 0
    wrong = []
    with cf.ThreadPoolExecutor(2) as ex:
        for path, truth, ok, bad in ex.map(one, IMAGES):
            print(f"{path.split('/')[-1]}: {len(ok)} of {len(truth)}, missed {', '.join(sorted(set(truth) - ok)) or 'none'}", f"WRONG {bad}" if bad else "")
            right, total, wrong = right + len(ok), total + len(truth), wrong + bad
    print(f"right {right} of {total}, wrong {len(wrong)}")
    sys.exit(right < AT_LEAST or bool(wrong))
