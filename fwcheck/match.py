"""Match components against the exploited vulnerability list.

The list (exploited.json) looks like {"generated": ..., "items": [{"cve", "name", "added", "sources", "action", "ranges": [...]}]}
where a range is [vendor, product, from, from_inclusive, to, to_inclusive]. An exact version has from == to.
The website has the same logic in JavaScript; tests/vectors.json is shared by both so they can't drift apart.
"""
import re

# component name as it appears in firmware -> CPE (vendor, product) pairs
ALIASES = {
    "linux": ["linux:linux_kernel"], "kernel": ["linux:linux_kernel"], "linux-kernel": ["linux:linux_kernel"], "linux_kernel": ["linux:linux_kernel"],
    "openssl": ["openssl:openssl"], "libopenssl": ["openssl:openssl"], "libssl": ["openssl:openssl"], "libcrypto": ["openssl:openssl"],
    "samba": ["samba:samba"], "sudo": ["sudo_project:sudo"], "glibc": ["gnu:glibc"], "libc6": ["gnu:glibc"], "bash": ["gnu:bash"],
    "nginx": ["f5:nginx", "nginx:nginx", "f5:nginx_open_source"], "openssh": ["openbsd:openssh"], "openssh-server": ["openbsd:openssh"],
    "exim": ["exim:exim"], "php": ["php:php"], "jquery": ["jquery:jquery"], "goahead": ["embedthis:goahead"], "boa": ["boa:boa"],
    "apache": ["apache:http_server"], "httpd": ["apache:http_server"], "polkit": ["polkit_project:polkit"], "freetype": ["freetype:freetype"],
    "libfreetype": ["freetype:freetype"], "libwebp": ["webmproject:libwebp"], "libvpx": ["webmproject:libvpx"], "log4j": ["apache:log4j"],
    "busybox": ["busybox:busybox"], "curl": ["haxx:curl", "haxx:libcurl"], "libcurl": ["haxx:libcurl", "haxx:curl"], "dnsmasq": ["thekelleys:dnsmasq"],
    "lighttpd": ["lighttpd:lighttpd"], "dropbear": ["dropbear_ssh_project:dropbear_ssh"], "sqlite": ["sqlite:sqlite"], "zlib": ["zlib:zlib"],
    "expat": ["libexpat_project:libexpat"], "libexpat": ["libexpat_project:libexpat"], "ffmpeg": ["ffmpeg:ffmpeg"], "pppd": ["samba:ppp", "point-to-point_protocol_project:point-to-point_protocol"],
    "ppp": ["samba:ppp", "point-to-point_protocol_project:point-to-point_protocol"], "hostapd": ["w1.fi:hostapd"], "wpa_supplicant": ["w1.fi:wpa_supplicant"], "u-boot": ["denx:u-boot"],
    "mbedtls": ["arm:mbed_tls"], "wolfssl": ["wolfssl:wolfssl"], "miniupnpd": ["miniupnp_project:miniupnpd"], "net-snmp": ["net-snmp:net-snmp"],
    "libpng": ["libpng:libpng"], "libxml2": ["xmlsoft:libxml2"], "openvpn": ["openvpn:openvpn"], "strongswan": ["strongswan:strongswan"], "mosquitto": ["eclipse:mosquitto"],
}


def normalise(name):
    n = name.strip().lower().replace(" ", "-")
    if n in ALIASES:
        return n
    # libopenssl3, libopenssl1.1, libcurl4, nginx-full, samba4-server
    for cut in (re.sub(r"[\d.]+$", "", n), re.sub(r"\d*-(full|ssl|server|libs|common|core|dev|utils?|extra|util)$", "", n), re.sub(r"\d+(-.*)?$", "", n)):
        if cut in ALIASES:
            return cut
    return n


def version_key(v):
    """1.0.2k -> comparable list; distro suffixes such as -r3, ~hash and +dfsg are dropped."""
    v = re.split(r"[-~+_ ]", v.strip().lstrip("vV"), maxsplit=1)[0]
    out = []
    for part in v.split("."):
        m = re.match(r"(\d+)([a-z]*)", part.lower())
        if not m:
            break
        out.append((int(m[1]), m[2]))
    while len(out) > 1 and out[-1] == (0, ""):
        out.pop()
    return out


def compare(a, b):
    x, y = version_key(a), version_key(b)
    n = max(len(x), len(y))
    x += [(0, "")] * (n - len(x))
    y += [(0, "")] * (n - len(y))
    return (x > y) - (x < y)


def in_range(version, rng):
    _, _, lo, lo_inc, hi, hi_inc = rng
    if not version_key(version):
        return False
    if lo is None and hi is None:
        return False  # "all versions" says nothing useful about this one
    if lo is not None:
        c = compare(version, lo)
        if c < 0 or (c == 0 and not lo_inc):
            return False
    if hi is not None:
        c = compare(version, hi)
        if c > 0 or (c == 0 and not hi_inc):
            return False
    return True


def match(components, items):
    """components: [{"name", "version"}]. Returns one finding per (component, version, cve)."""
    index = {}
    for it in items:
        for r in it["ranges"]:
            index.setdefault(f"{r[0]}:{r[1]}", []).append((it, r))
    out, seen = [], set()
    for c in components:
        for cpe in ALIASES.get(normalise(c["name"]), []):
            for it, r in index.get(cpe, []):
                k = (normalise_product(cpe), tuple(version_key(c["version"])), it["cve"])
                if k not in seen and in_range(c["version"], r):
                    seen.add(k)
                    fix = r[4] if r[4] and not r[5] else None
                    out.append({"component": "linux" if cpe == "linux:linux_kernel" else c["name"], "version": c["version"], "cve": it["cve"], "name": it["name"], "added": it["added"],
                                "sources": it["sources"], "fixed_in": fix, "kernel": cpe == "linux:linux_kernel"})
    return sorted(out, key=lambda f: (f["kernel"], f["component"], f["cve"]))


def normalise_product(cpe):
    return cpe.split(":")[1].replace("libcurl", "curl")


def covered(name):
    return normalise(name) in ALIASES
