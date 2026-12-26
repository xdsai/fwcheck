"""Find components in an unpacked firmware tree: package databases first, then version strings inside the files."""
import os
import re

MAX_FILE = 60_000_000
# Patterns must match a program naming itself. SSH clients list other versions they work around ("OpenSSH_6.6*") and
# scripts mention versions they need, so OpenSSL must carry its build date and OpenSSH its p-suffix.
STRINGS = {
    "openssl": rb"OpenSSL (\d\.\d\.\d+[a-z]{0,2})(?:-fips)? {1,2}(?:\d{1,2} )?[A-Z][a-z]{2} \d",
    "linux": rb"Linux version (\d+\.\d+\.\d+)",
    "curl": rb"(?:libcurl/|curl )(\d+\.\d+\.\d+)",
    "dnsmasq": rb"dnsmasq-(\d\.\d+)",
    "zlib": rb"(?:deflate|inflate) (1\.\d\.\d+)",
    "ffmpeg": rb"FFmpeg version n?(\d+\.\d+[.\d]*)",
    "samba": rb"Samba (\d\.\d+\.\d+)",
    "hostapd": rb"hostapd v(\d\.\d+)",
    "wpa_supplicant": rb"wpa_supplicant v(\d\.\d+)",
    "libpng": rb"libpng version (\d\.\d\.\d+)",
    "expat": rb"expat_(\d\.\d\.\d+)",
    "pppd": rb"pppd[ -](\d\.\d\.\d+)",
    "busybox": rb"BusyBox v(\d\.\d+\.\d+)",
    "u-boot": rb"U-Boot (\d{4}\.\d\d|\d\.\d\.\d)",
    "ntfs-3g": rb"ntfs-3g (\d{4}\.\d+\.\d+)",
    "mbedtls": rb"(?i:mbed ?TLS) (\d\.\d+\.\d+)",
    "uclibc": rb"uClibc(?:-ng)?[- ](\d\.\d+\.\d+)",
    "glibc": rb"GNU C Library[^\n]{0,60}version (\d\.\d+)",
    "goahead": rb"GoAhead[-/ ]\w*[/ ]?(\d\.\d+\.?\d*)",
    "boa": rb"Boa/(\d\.\d+\.\d+)",
    "thttpd": rb"thttpd/(\d\.\d+)",
    "lighttpd": rb"lighttpd/(\d\.\d+\.\d+)",
    "nginx": rb"nginx/(\d\.\d+\.\d+)",
    "dropbear": rb"dropbear[_ ]v?(\d{4}\.\d+|0\.\d+)",
    "openssh": rb"OpenSSH_(\d+\.\d+p\d)",
    "sqlite": rb"SQLite (?:version )?(3\.\d+\.\d+)",
    "iptables": rb"iptables v?(1\.\d\.\d+)",
    "jquery": rb"jQuery (?:JavaScript Library )?v(\d\.\d+\.\d+)",
    "net-snmp": rb"NET-SNMP version[: ]+(\d\.\d+[.\d]*)",
    "miniupnpd": rb"MiniUPnPd/(\d\.\d+)",
    "lua": rb"Lua (5\.\d\.\d+)",
    "quagga": rb"Quagga (?:version )?(\d\.\d+\.\d+)",
    "openvpn": rb"OpenVPN (2\.\d\.\d+)",
    "strongswan": rb"strongSwan (\d\.\d+\.\d+)",
    "live555": rb"LIVE555 Streaming Media v(\d{4}\.\d\d\.\d\d)",
    "gsoap": rb"gSOAP/(\d\.\d+)",
    "wolfssl": rb"wolfSSL (\d\.\d+\.\d+)",
    "xl2tpd": rb"xl2tpd-(\d\.\d+\.\d+)",
    "libpcap": rb"libpcap version (\d\.\d+\.\d+)",
    "tcpdump": rb"tcpdump version (\d\.\d+\.\d+)",
    "mosquitto": rb"mosquitto version (\d\.\d+\.\d+)",
    "bash": rb"GNU bash, version (\d\.\d+\.\d+)",
    "sudo": rb"Sudo version (1\.\d+\.\d+(?:p\d+)?)",
    "php": rb"PHP/(\d\.\d+\.\d+)",
    "exim": rb"Exim version (4\.\d+[.\d]*)",
}
STRINGS = {k: re.compile(v) for k, v in STRINGS.items()}
STATUS = re.compile(r"(?:^|/)(?:usr/lib/opkg/status|var/lib/dpkg/status|var/lib/opkg/status|lib/apk/db/installed)$")


def packages(text):
    """opkg/dpkg status files and Alpine/OpenWrt apk databases."""
    name = version = None
    for line in text.splitlines() + [""]:
        if line.startswith(("Package: ", "P:")):
            name = line.split(":", 1)[1].strip()
        elif line.startswith(("Version: ", "V:")):
            version = line.split(":", 1)[1].strip()
        elif not line.strip():
            if name and version and not name.startswith("kmod-"):
                yield name, version
            name = version = None


def scan_tree(root):
    """Returns (components, files_read). Each component carries where it was seen, so a person can check it."""
    found, files = {}, 0
    for base, _, names in os.walk(root):
        for f in names:
            p = os.path.join(base, f)
            try:
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                with open(p, "rb") as h:
                    data = h.read(MAX_FILE)
            except OSError:
                continue
            files += 1
            rel = os.path.relpath(p, root)
            if STATUS.search(p):
                for name, version in packages(data.decode("utf-8", "replace")):
                    found.setdefault((name, version), {"name": name, "version": version, "how": "package list", "where": rel})
                continue
            for name, rx in STRINGS.items():
                for v in set(rx.findall(data)):
                    v = v.decode("latin1")
                    found.setdefault((name, v), {"name": name, "version": v, "how": "version text", "where": rel})
    return sorted(found.values(), key=lambda c: (c["name"], c["version"])), files
