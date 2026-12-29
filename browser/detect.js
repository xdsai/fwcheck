// The same rules as fwcheck/detect.py, taken from it by tools/rules.py.
import RULES from "./rules.json";
const rx = s => new RegExp(s, "g"), strings = Object.entries(RULES.strings).map(([k, v]) => [k, rx(v)]), alone = Object.entries(RULES.alone).map(([k, [m, v]]) => [k, new RegExp(m), rx(v)]);
const names = Object.entries(RULES.names).map(([k, v]) => [k, new RegExp(v)]), MODULES = new RegExp(RULES.modules), STATUS = new RegExp(RULES.status);
const latin = new TextDecoder("latin1"), MAX_FILE = 60e6;

export function* packages(text) {
  let name, version;
  for (const line of (text + "\n").split("\n")) {
    if (line.startsWith("Package: ") || line.startsWith("P:")) name = line.slice(line.indexOf(":") + 1).trim();
    else if (line.startsWith("Version: ") || line.startsWith("V:")) version = line.slice(line.indexOf(":") + 1).trim();
    else if (!line.trim()) { if (name && version && !name.startsWith("kmod-")) yield [name, version]; name = version = undefined; }
  }
}

export class Finder {
  found = new Map(); built = []; files = 0;
  add(name, version, how, where) { const k = name + "\0" + version; if (!this.found.has(k)) this.found.set(k, { name, version, how, where }); }
  file(path, bytes) {
    this.files++;
    for (let o = MAX_FILE; o < bytes.length; o += MAX_FILE) this.text(path + " (part)", bytes.subarray(o - 200, o + MAX_FILE));
    this.text(path, bytes.length > MAX_FILE ? bytes.subarray(0, MAX_FILE) : bytes);
  }
  text(path, bytes) {
    const t = latin.decode(bytes), file = path.split("/").pop();
    if (STATUS.test(path)) { for (const [n, v] of packages(t)) this.add(n, v, "package list", path); return; }
    const elf = t.startsWith("\x7fELF"), java = bytes[0] === 0xca && bytes[1] === 0xfe && bytes[2] === 0xba && bytes[3] === 0xbe, seen = [];
    for (const [name, r] of strings) if (!(java && name === "openssh")) for (const m of t.matchAll(r)) seen.push([name, m[1], "version text"]);
    if (elf) for (const [name, marker, r] of alone) if (marker.test(t)) { const v = new Set([...t.matchAll(r)].map(m => m[1])); if (v.size === 1) seen.push([name, [...v][0], "version text"]); }
    for (const [name, r] of names) { const m = r.exec(file); if (m) seen.push([name, m[1], "file name"]); }
    const mod = MODULES.exec(path); if (mod) seen.push(["linux", mod[1], "module folder"]);
    const borrows = elf && t.includes("libcrypto.so") && !/^lib(crypto|ssl)/.test(file);
    for (const [name, v, how] of seen) if (borrows && name === "openssl") this.built.push([name, v, how, path]); else this.add(name, v, how, path);
  }
  done() {
    if (![...this.found.values()].some(c => /openssl|libssl/.test(c.name))) for (const x of this.built) this.add(...x);
    return [...this.found.values()].sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : a.version < b.version ? -1 : 1);
  }
}
