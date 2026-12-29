// The check on the front page and on /checker. The file is read by a worker in this tab and never sent anywhere.
const $ = id => document.getElementById(id), drop = $("drop"), pick = $("fw"), out = $("fwout"), MAX = 400e6;
const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); n.append(...kids); return n; };
const p = (t, c = "") => el("p", { textContent: t, className: c });
const size = n => n < 1e6 ? `${Math.ceil(n / 1e3)} kB` : `${(n / 1e6).toFixed(1)} MB`;
let worker, started;

function sbom(name, parts) { // same shape as the tool's --sbom
  return { bomFormat: "CycloneDX", specVersion: "1.5", serialNumber: `urn:uuid:${crypto.randomUUID()}`, version: 1,
    metadata: { timestamp: new Date().toISOString().slice(0, 19) + "Z", tools: { components: [{ type: "application", name: "fwcheck (browser)" }] }, component: { type: "firmware", name, "bom-ref": "root" } },
    components: parts.map((c, i) => ({ type: c.name === "linux" ? "operating-system" : "library", "bom-ref": `${i}-${c.name}`, name: c.name, version: c.version, purl: `pkg:generic/${encodeURIComponent(c.name.replace(/[^A-Za-z0-9._+-]/g, "-"))}@${encodeURIComponent(c.version)}`,
      properties: [{ name: "fwcheck:how", value: c.how }, { name: "fwcheck:where", value: c.where }] })) };
}

function show(name, r) {
  const few = r.parts.length < 5, res = [], left = "The command-line version opens many more formats.";
  if (!r.parts.length) {
    res.push(p(r.closed ? "This file looks encrypted, or packed in a way the browser can't open." : "Nothing in this file names itself with a version we recognise.", "hot"),
      p(`That says nothing about whether it's safe. ${left} If that can't open it either, ask your supplier for a parts list.`));
  } else {
    const n = r.matches.length, cves = new Set(r.matches.map(m => m.cve)).size;
    res.push(el("h3", { textContent: n ? `${cves} known exploited ${cves === 1 ? "vulnerability matches" : "vulnerabilities match"}` : "No known exploited vulnerability matches these versions", className: n ? "hot" : "" }));
    if (few || r.stopped) res.push(p(`${r.stopped ? "The file is bigger than a browser can fully unpack" : `Only ${r.parts.length} part${r.parts.length === 1 ? "" : "s"} recognised`}, so this isn't the whole picture. ${left}`, "note"));
    if (n) {
      const groups = new Map(); for (const m of r.matches) { const k = `${m.component} ${m.version}`; groups.set(k, [...groups.get(k) ?? [], m]); }
      for (const [k, ms] of groups) {
        const list = el("ul"); for (const m of ms) list.append(el("li", {}, el("a", { href: `https://nvd.nist.gov/vuln/detail/${m.cve}`, textContent: m.cve, rel: "noopener", target: "_blank" }), ` ${m.name}${m.fixed_in ? `, fixed in ${m.fixed_in}` : ""}`));
        res.push(el("details", { open: groups.size < 4 && ms.length < 6 }, el("summary", { textContent: `${k}: ${ms.length}` }), list));
      }
      res.push(p("A match means check it, not that your product is proven vulnerable. It goes by version number; your build options and your supplier's own fixes decide the rest."));
      if (r.parts.some(c => c.how === "package list" && /[-+]/.test(c.version) && r.matches.some(m => m.component === c.name && m.version === c.version))) res.push(p("Distributions such as Debian and OpenWrt often fix a hole without changing the main version. Check the part after the - or + against their security notes."));
    }
    const list = el("ul", { className: "m" }); for (const c of r.parts) list.append(el("li", { title: c.where, textContent: `${c.name} ${c.version}` }));
    res.push(el("details", {}, el("summary", { textContent: `${r.parts.length} part${r.parts.length === 1 ? "" : "s"} found in ${r.files} files` }), list));
    const save = el("button", { textContent: "Save as SBOM", className: "alt" });
    save.onclick = () => { const a = el("a", { href: URL.createObjectURL(new Blob([JSON.stringify(sbom(name, r.parts), null, 1)], { type: "application/json" })), download: `${name.replace(/\.[^.]+$/, "") || "firmware"}.cdx.json` }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); };
    res.push(el("div", { className: "row" }, save, el("a", { href: "/watch", textContent: "Get a mail when a new one matches these parts" })));
  }
  out.replaceChildren(p(name, "small muted"), ...res);
}

function check(file) {
  if (!file) return;
  worker?.terminate();
  if (file.size > MAX) return out.replaceChildren(p(`${file.name} is ${size(file.size)}, too big for a browser tab. The command-line version handles it.`, "hot"));
  if (!file.size) return out.replaceChildren(p("That file is empty.", "hot"));
  const line = p(`Opening ${file.name} (${size(file.size)})...`); out.replaceChildren(line); drop.classList.add("busy"); started = Date.now();
  worker = new Worker("/quick-worker.js");
  const end = () => { worker.terminate(); worker = null; drop.classList.remove("busy"); pick.value = ""; };
  worker.onmessage = ({ data: r }) => {
    if (r.progress) { line.textContent = `Reading ${file.name}: ${r.progress} files so far...`; return; }
    end();
    if (r.error) return out.replaceChildren(p(r.error, "hot"));
    show(file.name, r); window.plausible?.("Checker used");
  };
  worker.onerror = () => { end(); out.replaceChildren(p("This browser couldn't run the check. The command-line version works everywhere Docker does.", "hot")); };
  worker.postMessage(file);
}

pick.addEventListener("change", () => check(pick.files[0]));
for (const t of ["dragenter", "dragover"]) drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add("over"); });
for (const t of ["dragleave", "drop"]) drop.addEventListener(t, e => { e.preventDefault(); drop.classList.remove("over"); });
drop.addEventListener("drop", e => check(e.dataTransfer.files[0]));
// a file dropped next to the box shouldn't replace the page
for (const t of ["dragover", "drop"]) addEventListener(t, e => e.preventDefault());
