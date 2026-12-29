import { walk } from "./unpack.js";
import { Finder } from "./detect.js";
import { match } from "./match.js";

const latinEntropy = b => { // high and even all the way through: encrypted, or packed in a way we can't open
  const mid = b.subarray(Math.max(0, (b.length >> 1) - 1e6), (b.length >> 1) + 1e6), n = new Uint32Array(256);
  for (const x of mid) n[x]++;
  let e = 0; for (const c of n) if (c) e -= c / mid.length * Math.log2(c / mid.length);
  return e > 7.98;
};

onmessage = async ({ data: file }) => {
  try {
    const list = fetch("/data/exploited.json").then(r => r.ok ? r.json() : Promise.reject(new Error("list")));
    list.catch(() => {});
    const b = new Uint8Array(await file.arrayBuffer()), f = new Finder(); let last = 0;
    const s = walk(b, (path, bytes) => { f.file(path, bytes); if (Date.now() - last > 200) { last = Date.now(); postMessage({ progress: f.files }); } });
    const parts = f.done();
    let items; try { items = (await list).items; } catch { return postMessage({ error: "The file was read, but the list of exploited vulnerabilities didn't load. Check your connection and try again." }); }
    postMessage({ parts, matches: match(parts, items), files: f.files, opened: s.kinds.size > 0, stopped: s.stopped, closed: s.kinds.size === 0 && latinEntropy(b) });
  } catch (e) { postMessage({ error: e instanceof RangeError ? "Your browser ran out of memory for this file. The command below handles bigger ones." : "Something went wrong while reading this file. The command below may still open it." }); }
};
