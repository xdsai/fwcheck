// Same logic as fwcheck/match.py in the open source checker. test/vectors.json is shared so they can't drift apart.
// Used by the worker and by the browser check on /checker.
export const ALIASES = {"linux": ["linux:linux_kernel"], "kernel": ["linux:linux_kernel"], "linux-kernel": ["linux:linux_kernel"], "linux_kernel": ["linux:linux_kernel"], "openssl": ["openssl:openssl"], "libopenssl": ["openssl:openssl"], "libssl": ["openssl:openssl"], "libcrypto": ["openssl:openssl"], "samba": ["samba:samba"], "sudo": ["sudo_project:sudo"], "glibc": ["gnu:glibc"], "libc6": ["gnu:glibc"], "bash": ["gnu:bash"], "nginx": ["f5:nginx", "nginx:nginx", "f5:nginx_open_source"], "openssh": ["openbsd:openssh"], "openssh-server": ["openbsd:openssh"], "exim": ["exim:exim"], "php": ["php:php"], "jquery": ["jquery:jquery"], "goahead": ["embedthis:goahead"], "boa": ["boa:boa"], "apache": ["apache:http_server"], "httpd": ["apache:http_server"], "polkit": ["polkit_project:polkit"], "freetype": ["freetype:freetype"], "libfreetype": ["freetype:freetype"], "libwebp": ["webmproject:libwebp"], "libvpx": ["webmproject:libvpx"], "log4j": ["apache:log4j"], "busybox": ["busybox:busybox"], "curl": ["haxx:curl", "haxx:libcurl"], "libcurl": ["haxx:libcurl", "haxx:curl"], "dnsmasq": ["thekelleys:dnsmasq"], "lighttpd": ["lighttpd:lighttpd"], "dropbear": ["dropbear_ssh_project:dropbear_ssh"], "sqlite": ["sqlite:sqlite"], "zlib": ["zlib:zlib"], "expat": ["libexpat_project:libexpat"], "libexpat": ["libexpat_project:libexpat"], "ffmpeg": ["ffmpeg:ffmpeg"], "pppd": ["samba:ppp", "point-to-point_protocol_project:point-to-point_protocol"], "ppp": ["samba:ppp", "point-to-point_protocol_project:point-to-point_protocol"], "hostapd": ["w1.fi:hostapd"], "wpa_supplicant": ["w1.fi:wpa_supplicant"], "u-boot": ["denx:u-boot"], "mbedtls": ["arm:mbed_tls"], "wolfssl": ["wolfssl:wolfssl"], "miniupnpd": ["miniupnp_project:miniupnpd"], "net-snmp": ["net-snmp:net-snmp"], "libpng": ["libpng:libpng"], "libxml2": ["xmlsoft:libxml2"], "openvpn": ["openvpn:openvpn"], "strongswan": ["strongswan:strongswan"], "mosquitto": ["eclipse:mosquitto"]};

export function normalise(name) {
  const n = name.trim().toLowerCase().replaceAll(" ", "-");
  if (Object.hasOwn(ALIASES, n)) return n;
  for (const cut of [n.replace(/[\d.]+$/, ""), n.replace(/\d*-(full|ssl|server|libs|common|core|dev|utils?|extra|util)$/, ""), n.replace(/\d+(-.*)?$/, "")])
    if (Object.hasOwn(ALIASES, cut)) return cut;
  return n;
}

export function versionKey(v) {
  const out = [];
  for (const part of v.trim().replace(/^[vV]+/, "").split(/[-~+_ ]/)[0].split(".")) {
    const m = part.toLowerCase().match(/^(\d+)([a-z]*)/);
    if (!m) break;
    out.push([Number(m[1]), m[2]]);
  }
  while (out.length > 1 && out.at(-1)[0] === 0 && out.at(-1)[1] === "") out.pop();
  return out;
}

export function compare(a, b) {
  const x = versionKey(a), y = versionKey(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const [p, s] = x[i] ?? [0, ""], [q, t] = y[i] ?? [0, ""];
    if (p !== q) return p > q ? 1 : -1;
    if (s !== t) return s > t ? 1 : -1;
  }
  return 0;
}

export function inRange(version, [, , lo, loInc, hi, hiInc]) {
  if (!versionKey(version).length || (lo == null && hi == null)) return false;
  if (lo != null) { const c = compare(version, lo); if (c < 0 || (c === 0 && !loInc)) return false; }
  if (hi != null) { const c = compare(version, hi); if (c > 0 || (c === 0 && !hiInc)) return false; }
  return true;
}

export function match(components, items) {
  const index = new Map();
  for (const it of items) for (const r of it.ranges) {
    const k = `${r[0]}:${r[1]}`;
    if (!index.has(k)) index.set(k, []);
    index.get(k).push([it, r]);
  }
  const out = [], seen = new Set();
  for (const c of components) for (const cpe of ALIASES[normalise(c.name)] ?? []) for (const [it, r] of index.get(cpe) ?? []) {
    const k = [cpe.split(":")[1].replace("libcurl", "curl"), JSON.stringify(versionKey(c.version)), it.cve].join("|");
    if (seen.has(k) || !inRange(c.version, r)) continue;
    seen.add(k);
    const kernel = cpe === "linux:linux_kernel";
    out.push({ component: kernel ? "linux" : c.name, version: c.version, cve: it.cve, name: it.name, added: it.added, sources: it.sources, fixed_in: r[4] && !r[5] ? r[4] : null, kernel });
  }
  return out.sort((a, b) => a.kernel - b.kernel || a.component.localeCompare(b.component) || a.cve.localeCompare(b.cve));
}

// CycloneDX or SPDX JSON -> [{name, version}]
export function readSbom(doc) {
  const out = new Map(), add = (n, v) => n && v && v !== "NOASSERTION" && out.set(`${n}\n${v}`, { name: String(n).slice(0, 120), version: String(v).slice(0, 80) });
  if (doc?.bomFormat === "CycloneDX") {
    const stack = [...(doc.components ?? [])];
    while (stack.length) { const c = stack.pop(); stack.push(...(c.components ?? [])); add(c.name, c.version); }
  } else if (doc?.spdxVersion) for (const p of doc.packages ?? []) add(p.name, p.versionInfo);
  else throw new Error("This is neither a CycloneDX nor an SPDX JSON file.");
  return [...out.values()];
}

// "openssl 1.1.1k" per line
export function readLines(text) {
  return text.split("\n").map(l => l.trim().match(/^(.+?)[\s,;=@]+v?(\d\S*)$/)).filter(Boolean).map(m => ({ name: m[1].trim().slice(0, 120), version: m[2].slice(0, 80) }));
}
