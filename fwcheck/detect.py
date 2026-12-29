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
    "httpd": rb"\0Apache/(2\.\d\.\d+)",
    "libvpx": rb"WebM Project VP[89] (?:De|En)coder v(\d\.\d+\.\d+)",
}
STRINGS = {k: re.compile(v) for k, v in STRINGS.items()}
# Programs that keep their version as a string of its own: (what only this program says, the version between two NULs).
# Used only in ELF files, and only when exactly one string fits.
ALONE = {
    "dropbear": (rb"Dropbear (?:SSH|server|sshd)", rb"20[12]\d\.\d{1,2}"),
    "dnsmasq": (rb"uk\.org\.thekelleys\.dnsmasq|dnsmasq was compiled", rb"2\.\d{2}"),
    "pppd": (rb"pppd version %s", rb"2\.\d\.\d{1,2}"),
    "nftables": (rb"\0libnftables\.so|nft_ctx_new", rb"[01]\.\d\.\d{1,2}"),
    "jansson": (rb"jansson_version_str", rb"2\.\d{1,2}(?:\.\d)?"),
    "iw": (rb"iw version|Usage:\t%s \[options\] command", rb"[56]\.\d{1,2}"),
    "musl": (rb"musl libc", rb"1\.\d\.\d{1,2}"),
    "polkit": (rb"pkexec version %s|pkexec --version", rb"0\.1\d\d|1[2-9]\d"),
}
ALONE = {k: (re.compile(m), re.compile(rb"\0(" + v + rb")(?=\0)")) for k, (m, v) in ALONE.items()}
# File names that carry the real release number. Most library names don't: libssl.so.1.1 says little about the release.
NAMES = {
    "mbedtls": r"libmbedtls\.so\.(\d\.\d+\.\d+)$",
    "zlib": r"libz\.so\.(1\.\d\.\d+)$",
    "log4j": r"log4j-core-(2\.\d+\.\d+)\.jar$",
}
NAMES = {k: re.compile(v) for k, v in NAMES.items()}
MODULES = re.compile(r"(?:^|/)lib/modules/(\d+\.\d+\.\d+)[^/]*/")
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


def scan_tree(root, package_lists=True):
    """Returns (components, files_read). Each component carries where it was seen, so a person can check it."""
    found, files, built = {}, 0, []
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
                if not package_lists:
                    continue
                for name, version in packages(data.decode("utf-8", "replace")):
                    found.setdefault((name, version), {"name": name, "version": version, "how": "package list", "where": rel})
                continue
            seen = [(name, v.decode("latin1"), "version text") for name, rx in STRINGS.items() for v in set(rx.findall(data))]
            if data[:4] == b"\xca\xfe\xba\xbe":  # a Java class naming OpenSSH talks about the other side of a connection
                seen = [x for x in seen if x[0] != "openssh"]
            if data[:4] == b"\x7fELF":
                for name, (marker, rx) in ALONE.items():
                    if marker.search(data) and len(v := set(rx.findall(data))) == 1:
                        seen.append((name, v.pop().decode("latin1"), "version text"))
            seen += [(name, m[1], "file name") for name, rx in NAMES.items() if (m := rx.search(f))]
            if m := MODULES.search("/" + rel):
                seen.append(("linux", m[1], "module folder"))
            # A program that loads the system's libcrypto only notes which OpenSSL it was built with. That isn't another copy.
            borrows = data[:4] == b"\x7fELF" and b"libcrypto.so" in data and not f.startswith(("libcrypto", "libssl"))
            for name, v, how in seen:
                item = {"name": name, "version": v, "how": how, "where": rel}
                if borrows and name == "openssl":
                    built.append(item)
                else:
                    found.setdefault((name, v), item)
    if not any("openssl" in name or "libssl" in name for name, _ in found):
        for item in built:
            found.setdefault((item["name"], item["version"]), item)
    return sorted(found.values(), key=lambda c: (c["name"], c["version"])), files
