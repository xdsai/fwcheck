// Opens the common firmware containers in the browser: zip, tar, cpio, gzip, xz, lzma, lzo, zstd, squashfs 4, ext2-4, UBI, UBIFS, JFFS2.
// Everything else stays closed, and the page says so. The full tool (unblob in Docker) opens many more formats.
import { gunzipSync, inflateSync, unzlibSync, unzipSync } from "fflate";
import { decompress as unzstd } from "fzstd";
import { decompress as unlzma, decompressRawLzma2 } from "lzma1";

const MAX_OUT = 700e6, MAX_ONE = 300e6;
const latin = new TextDecoder("latin1");
const u16 = (b, o) => b[o] | b[o + 1] << 8, u32 = (b, o) => (b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24) >>> 0, u64 = (b, o) => u32(b, o) + u32(b, o + 4) * 2 ** 32;
const b32 = (b, o) => (b[o] << 24 | b[o + 1] << 16 | b[o + 2] << 8 | b[o + 3]) >>> 0;
const bad = why => { throw new Error(why); };
const ascii = (b, o, n) => { let s = ""; for (let i = o; i < o + n && b[i]; i++) s += String.fromCharCode(b[i]); return s; };

export function concat(parts) {
  let n = 0; for (const p of parts) n += p.length;
  const out = new Uint8Array(n); n = 0; for (const p of parts) { out.set(p, n); n += p.length; }
  return out;
}

/* ---------- single streams ---------- */

function lzma2Length(b, o) { // walks the chunk headers to find where the data ends
  for (let i = o; ;) {
    if (i >= b.length) bad("xz: cut off");
    const c = b[i];
    if (c === 0) return i + 1 - o;
    if (c === 1 || c === 2) i += 3 + (b[i + 1] << 8 | b[i + 2]) + 1;
    else if (c >= 0x80) i += 5 + (b[i + 3] << 8 | b[i + 4]) + 1 + (c >= 0xc0 ? 1 : 0);
    else bad("xz: damaged");
  }
}

// Branch filters (ARM, x86 ...) only move jump addresses inside machine code, so version text survives without undoing them.
export function unxz(b, o = 0) {
  const start = o, check = [0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64][b[o + 7] & 15], out = [];
  o += 12;
  while (b[o] !== 0) {
    if (o >= b.length) bad("xz: cut off");
    const head = (b[o] + 1) * 4, flags = b[o + 1]; let p = o + 2, dict = 0;
    const vli = () => { let v = 0, m = 1, c; do { c = b[p++]; v += (c & 127) * m; m *= 128; } while (c & 128); return v; };
    if (flags & 0x40) vli();
    if (flags & 0x80) vli();
    for (let i = 0; i <= (flags & 3); i++) { const id = vli(), n = vli(); if (id === 0x21) { const d = b[p]; dict = d === 40 ? 0xffffffff : (2 | d & 1) << (d >> 1) + 11; } p += n; }
    if (!dict) bad("xz: unknown filter");
    o += head;
    const n = lzma2Length(b, o);
    out.push(decompressRawLzma2(b.subarray(o, o + n), { dictSize: Math.min(dict >>> 0, 64 << 20) }));
    o += n; while ((o - start) % 4) o++;
    o += check;
  }
  return { data: out.length === 1 ? out[0] : concat(out), end: o };
}

export function lzo1x(b, size) {
  const out = new Uint8Array(size); let i = 0, o = 0, t, state = 0;
  const more = base => { let n = base; while (b[i] === 0) { n += 255; if (++i >= b.length) bad("lzo"); } return n + b[i++]; };
  const copy = (dist, n) => { let p = o - dist; if (p < 0 || dist <= 0) bad("lzo"); while (n--) out[o++] = out[p++]; };
  const lit = n => { if (i + n > b.length || o + n > size) bad("lzo"); while (n--) out[o++] = b[i++]; };
  if (b[0] > 17) { t = b[i++] - 17; lit(t); state = t < 4 ? t : 4; }
  for (;;) {
    if (i >= b.length) bad("lzo");
    t = b[i++];
    let next;
    if (t < 16) {
      if (state === 0) { lit(t === 0 ? more(18) : t + 3); state = 4; continue; }
      next = t & 3;
      if (state === 4) copy(0x801 + (t >> 2) + (b[i++] << 2), 3); else copy(1 + (t >> 2) + (b[i++] << 2), 2);
    } else if (t < 32) {
      let n = t & 7; n = n === 0 ? more(9) : n + 2;
      const d = u16(b, i); i += 2; next = d & 3;
      const dist = 0x4000 + ((t & 8) << 11) + (d >> 2);
      if (dist === 0x4000) return out.subarray(0, o);
      copy(dist, n);
    } else if (t < 64) {
      let n = t & 31; n = n === 0 ? more(33) : n + 2;
      const d = u16(b, i); i += 2; next = d & 3; copy(1 + (d >> 2), n);
    } else if (t < 128) { next = t & 3; copy(1 + (t >> 2 & 7) + (b[i++] << 3), 3 + (t >> 5 & 1)); }
    else { next = t & 3; copy(1 + (t >> 2 & 7) + (b[i++] << 3), 5 + (t >> 5 & 3)); }
    lit(next); state = next;
  }
}

export function lz4(b, size) {
  const out = new Uint8Array(size); let i = 0, o = 0;
  while (i < b.length) {
    const t = b[i++]; let n = t >> 4;
    if (n === 15) { let c; do { c = b[i++]; n += c; } while (c === 255); }
    out.set(b.subarray(i, i + n), o); i += n; o += n;
    if (i >= b.length) break;
    const d = u16(b, i); i += 2; n = t & 15;
    if (n === 15) { let c; do { c = b[i++]; n += c; } while (c === 255); }
    n += 4; if (!d || d > o) bad("lz4"); let p = o - d; while (n--) out[o++] = out[p++];
  }
  return out.subarray(0, o);
}

// The kernel's own LZO wrapper (lzop): blocks of [size out, size in, checksums].
export function lzop(b) {
  const v = b[9] << 8 | b[10], flags = b32(b, v >= 0x940 ? 17 : 16); let o = (v >= 0x940 ? 21 : 20) + (flags & 0x800 ? 4 : 0) + 8 + (v >= 0x940 ? 4 : 0); o += 1 + b[o] + 4;
  const sums = (flags & 1) + (flags >> 8 & 1), packed = (flags >> 1 & 1) + (flags >> 9 & 1), out = [];
  for (let n = 0; o + 8 < b.length;) {
    const d = b32(b, o); if (!d) { o += 4; break; }
    const c = b32(b, o + 4); if (c > d || d > 64e6 || (n += d) > MAX_ONE) bad("lzop"); o += 8 + 4 * (sums + (c < d ? packed : 0));
    out.push(c < d ? lzo1x(b.subarray(o, o + c), d) : b.subarray(o, o + c)); o += c;
  }
  if (!out.length) bad("lzop"); return { data: concat(out), end: o };
}

// fflate reserves three times the input, so a small stream inside a big image is tried on a small piece first.
function inflate(b) {
  for (let n = 1 << 20; ; n *= 8) { try { return inflateSync(b.subarray(0, n)); } catch (e) { if (n >= b.length || e.code !== 0) throw e; } }
}

function zstdLength(b) {
  const d = b[4], single = d >> 5 & 1; let o = 5 + (single ? 0 : 1) + [0, 1, 2, 4][d & 3] + [single, 2, 4, 8][d >> 6];
  for (;;) { if (o + 3 > b.length) bad("zstd: cut off"); const h = b[o] | b[o + 1] << 8 | b[o + 2] << 16, t = h >> 1 & 3; if (t === 3) bad("zstd: damaged"); o += 3 + (t === 1 ? 1 : h >> 3); if (h & 1) return o + (d & 4 ? 4 : 0); }
}

const zlibOrRaw = (b, size) => { try { return unzlibSync(b, size ? { out: new Uint8Array(size) } : undefined); } catch { return inflateSync(b); } };

/* ---------- file systems: each yields [path, bytes] ---------- */

export function* squashfs(b) {
  const inodeCount = u32(b, 4), block = u32(b, 12), fragCount = u32(b, 16), comp = u16(b, 20), used = u64(b, 40), major = u16(b, 28);
  if (major !== 4 || block < 4096 || block > 1 << 20 || used > b.length + 4096) bad("squashfs: another version, or damaged");
  const un = (c, size) => comp === 1 ? zlibOrRaw(c) : comp === 4 ? unxz(c).data : comp === 6 ? unzstd(c) : comp === 3 ? lzo1x(c, size) : comp === 5 ? lz4(c, size) : comp === 2 ? (c[0] === 0x5d || c[0] === 0x6d ? unlzma(c) : unxz(c).data) : bad("squashfs: unknown compression");
  const root = u64(b, 32), inodeT = u64(b, 64), dirT = u64(b, 72), fragT = u64(b, 80);
  const table = (from, to) => { // metadata blocks between two offsets, plus where each one starts in the unpacked table
    const at = new Map(), parts = []; let o = from, n = 0;
    while (o < to) { at.set(o - from, n); const h = u16(b, o), len = h & 0x7fff; if (!len) break; const raw = b.subarray(o + 2, o + 2 + len), d = h & 0x8000 ? raw : un(raw, 8192); parts.push(d); n += d.length; o += 2 + len; }
    return { data: concat(parts), at };
  };
  const inodes = table(inodeT, dirT);
  const frags = [];
  let dirEnd = [fragT, u64(b, 88), u64(b, 48), u64(b, 56), used].filter(x => x > dirT && x <= used).sort((x, y) => x - y)[0] ?? used;
  if (fragCount) {
    const first = u64(b, fragT); if (first > dirT) dirEnd = Math.min(dirEnd, first);
    for (let i = 0; i < Math.ceil(fragCount / 512); i++) {
      const o = u64(b, fragT + i * 8), h = u16(b, o), raw = b.subarray(o + 2, o + 2 + (h & 0x7fff)), d = h & 0x8000 ? raw : un(raw, 8192);
      for (let j = 0; j + 16 <= d.length && frags.length < fragCount; j += 16) frags.push([u64(d, j), u32(d, j + 8)]);
    }
  }
  const dirs = table(dirT, dirEnd);
  const getBlock = (at, sz, full) => sz === 0 ? new Uint8Array(full) : sz & 0x1000000 ? b.subarray(at, at + (sz & 0xffffff)) : un(b.subarray(at, at + (sz & 0xffffff)), block);
  let lastFrag = -1, fragData = null;
  const I = inodes.data, D = dirs.data, seen = new Set(), stack = [[root, ""]]; let count = 0;
  while (stack.length && count++ <= inodeCount + 5) {
    const [ref, path] = stack.pop(), base = inodes.at.get(Math.floor(ref / 65536));
    if (base === undefined) continue;
    const p = base + ref % 65536, type = u16(I, p);
    if (type === 1 || type === 8) {
      if (seen.has(ref)) continue; seen.add(ref);
      const start = type === 1 ? u32(I, p + 16) : u32(I, p + 24), size = type === 1 ? u16(I, p + 24) : u32(I, p + 20), off = type === 1 ? u16(I, p + 26) : u16(I, p + 34);
      const s = dirs.at.get(start); if (s === undefined || size <= 3) continue;
      let q = s + off; const end = q + size - 3;
      while (q < end) {
        const n = u32(D, q) + 1, ib = u32(D, q + 4); q += 12;
        for (let i = 0; i < n && q < end; i++) { const o = u16(D, q), t = u16(D, q + 4), len = u16(D, q + 6) + 1, name = latin.decode(D.subarray(q + 8, q + 8 + len)); q += 8 + len; if (t === 1 || t === 2) stack.push([ib * 65536 + o, path + "/" + name]); }
      }
    } else if (type === 2 || type === 9) {
      const big = type === 9, start = big ? u64(I, p + 16) : u32(I, p + 16), size = big ? u64(I, p + 24) : u32(I, p + 28), frag = u32(I, big ? p + 44 : p + 20), foff = u32(I, big ? p + 48 : p + 24), list = p + (big ? 56 : 32);
      if (size > MAX_ONE) continue;
      const n = frag === 0xffffffff ? Math.ceil(size / block) : Math.floor(size / block), parts = []; let at = start;
      try {
        for (let i = 0; i < n; i++) { const sz = u32(I, list + i * 4); parts.push(getBlock(at, sz, Math.min(block, size - i * block))); at += sz & 0xffffff; }
        if (frag !== 0xffffffff && size % block && frags[frag]) { if (lastFrag !== frag) { fragData = getBlock(frags[frag][0], frags[frag][1], 0); lastFrag = frag; } parts.push(fragData.subarray(foff, foff + size % block)); }
      } catch { continue; }
      yield [path, parts.length === 1 ? parts[0] : concat(parts)];
    }
  }
}

export function* ext4(b) { // ext2, 3 and 4
  const S = 1024, bs = 1024 << u32(b, S + 24), per = u32(b, S + 40), isize = u32(b, S + 76) ? u16(b, S + 88) : 128, desc = u32(b, S + 96) & 0x80 ? u16(b, S + 254) || 32 : 32, first = u32(b, S + 20), count = u32(b, S);
  if (bs > 65536 || !per || isize < 128) bad("ext4: damaged");
  const inode = n => (u32(b, (first + 1) * bs + Math.floor((n - 1) / per) * desc + 8)) * bs + (n - 1) % per * isize;
  function* extents(p, depth = 0) { // [file block, count, disk block]
    if (u16(b, p) !== 0xf30a || depth > 5) return;
    for (let i = 0, n = u16(b, p + 2), leaf = !u16(b, p + 6); i < n; i++) { const e = p + 12 + i * 12; if (leaf) { const len = u16(b, e + 4); if (len <= 32768) yield [u32(b, e), len, u32(b, e + 8)]; } else yield* extents(u32(b, e + 4) * bs, depth + 1); }
  }
  function* blocks(p, last) { // the older way: 12 direct blocks, then lists of lists
    let at = 0; const list = function* (k, lvl) { if (at > last) return; if (!lvl) { if (k) yield [at, 1, k]; at++; return; } if (!k) { at += (bs / 4) ** lvl; return; } for (let j = 0; j < bs / 4; j++) yield* list(u32(b, k * bs + j * 4), lvl - 1); };
    for (let i = 0; i < 12; i++) yield* list(u32(b, p + i * 4), 0);
    for (let i = 0; i < 3; i++) if (u32(b, p + 48 + i * 4)) yield* list(u32(b, p + 48 + i * 4), i + 1);
  }
  const read = (p, size) => {
    if (u32(b, p + 32) & 0x10000000) return b.subarray(p + 40, p + 40 + Math.min(size, 60));
    const out = new Uint8Array(size);
    for (const [at, n, disk] of u32(b, p + 32) & 0x80000 ? extents(p + 40) : blocks(p + 40, size / bs)) { if (at * bs >= size) break; out.set(b.subarray(disk * bs, Math.min((disk + n) * bs, disk * bs + size - at * bs)), at * bs); }
    return out;
  };
  const stack = [[2, ""]], seen = new Set(); let files = 0;
  while (stack.length && seen.size <= count) {
    const [n, path] = stack.pop(); if (seen.has(n)) continue; seen.add(n);
    const p = inode(n), kind = u16(b, p) >> 12, size = u32(b, p + 4) + (kind === 8 ? u32(b, p + 108) * 2 ** 32 : 0);
    if (size > MAX_ONE) continue;
    if (kind === 8) { files++; yield [path, read(p, size)]; }
    else if (kind === 4) { const d = read(p, size); for (let o = 0; o + 8 <= d.length;) { const i = u32(d, o), len = u16(d, o + 4), nl = d[o + 6]; if (len < 8) break; const name = latin.decode(d.subarray(o + 8, o + 8 + nl)); if (i && name !== "." && name !== ".." && i <= count) stack.push([i, path + "/" + name]); o += len; } }
  }
  if (!files) bad("ext4: empty");
}

function* tree(files, names) { // inode -> bytes, inode -> [parent inode, name]
  const path = i => { let s = "", n = 0; while (names.has(i) && n++ < 40) { const [p, name] = names.get(i); s = "/" + name + s; i = p; } return s; };
  for (const [i, d] of files) yield [path(i) || "/file-" + i, d];
}

export function* jffs2(b) {
  const le = u16(b, 0) === 0x1985, r16 = le ? u16 : (x, o) => x[o] << 8 | x[o + 1], r32 = le ? u32 : b32, nodes = new Map(), names = new Map(); let hits = 0;
  for (let o = 0; o + 12 <= b.length;) {
    if (r16(b, o) !== 0x1985) { o += 4; continue; }
    const type = r16(b, o + 2), len = r32(b, o + 4);
    if (len < 12 || o + len > b.length) { o += 4; continue; }
    if (type === 0xe001) { const p = r32(b, o + 12), v = r32(b, o + 16), i = r32(b, o + 20), n = b[o + 28]; if (i && !(names.get(i)?.[2] > v)) names.set(i, [p, latin.decode(b.subarray(o + 40, o + 40 + n)), v]); }
    else if (type === 0xe002) {
      const i = r32(b, o + 12), v = r32(b, o + 16), off = r32(b, o + 44), c = r32(b, o + 48), d = r32(b, o + 52), how = b[o + 56], raw = b.subarray(o + 68, o + 68 + c);
      if (d && d <= 65536) { if (!nodes.has(i)) nodes.set(i, []); nodes.get(i).push([v, off, d, how, raw]); }
    }
    hits++; o += len + 3 & ~3;
  }
  if (hits < 8) bad("jffs2: too little");
  const files = new Map();
  for (const [i, l] of nodes) {
    let size = 0; for (const n of l) size = Math.max(size, n[1] + n[2]);
    if (size > MAX_ONE) continue;
    const out = new Uint8Array(size);
    for (const [, off, d, how, raw] of l.sort((x, y) => x[0] - y[0])) { try { out.set((how === 0 ? raw : how === 6 ? unzlibSync(raw) : how === 7 ? lzo1x(raw, d) : bad("x")).subarray(0, d), off); } catch { /* one lost page doesn't matter for version text */ } }
    files.set(i, out);
  }
  yield* tree(files, names);
}

export function* ubifs(b) {
  const names = new Map(), nodes = new Map(); let hits = 0;
  for (let o = 0; o + 24 <= b.length;) {
    if (u32(b, o) !== 0x06101831) { o += 8; continue; }
    const len = u32(b, o + 16), type = b[o + 20], sq = u64(b, o + 8);
    if (len < 24 || o + len > b.length) { o += 8; continue; }
    if (type === 2) { const i = u64(b, o + 40), n = u16(b, o + 50); if (i && !(names.get(i)?.[2] > sq)) names.set(i, [u32(b, o + 24), latin.decode(b.subarray(o + 56, o + 56 + n)), sq]); }
    else if (type === 1) { const i = u32(b, o + 24), k = u32(b, o + 28) & 0x1fffffff, had = nodes.get(i) ?? new Map(); if (!(had.get(k)?.[0] > sq)) had.set(k, [sq, u32(b, o + 40), u16(b, o + 44), b.subarray(o + 48, o + len)]); nodes.set(i, had); }
    hits++; o += len + 7 & ~7;
  }
  if (hits < 8) bad("ubifs: too little");
  const files = new Map();
  for (const [i, m] of nodes) {
    let top = 0, size = 0; for (const [k, n] of m) if (k >= top) { top = k; size = k * 4096 + n[1]; }
    if (size > MAX_ONE) continue;
    const out = new Uint8Array(size);
    for (const [k, [, d, how, raw]] of m) { try { out.set((how === 0 ? raw : how === 1 ? lzo1x(raw, d) : how === 2 ? inflateSync(raw) : how === 3 ? unzstd(raw) : bad("x")).subarray(0, d), k * 4096); } catch { /* as above */ } }
    files.set(i, out);
  }
  yield* tree(files, names);
}

export function ubi(b) { // physical blocks -> one byte string per volume
  let peb = 0; for (const s of [16384, 65536, 131072, 262144, 524288, 1048576, 2097152]) if (b32(b, s) === 0x55424923) { peb = s; break; }
  if (!peb) bad("ubi: one block only");
  const vols = new Map(); let end = 0;
  for (let o = 0; o + 64 <= b.length && b32(b, o) === 0x55424923; o += peb) {
    end = Math.min(o + peb, b.length);
    const vid = o + b32(b, o + 16), data = o + b32(b, o + 20);
    if (vid + 64 > b.length || b32(b, vid) !== 0x55424921) continue;
    const v = b32(b, vid + 8), l = b32(b, vid + 12); if (v >= 0x7fffefff) continue;
    if (!vols.has(v)) vols.set(v, new Map());
    vols.get(v).set(l, b.subarray(data, Math.min(o + peb, b.length)));
  }
  return { vols: [...vols].map(([v, m]) => ["/volume-" + v, concat([...m].sort((x, y) => x[0] - y[0]).map(x => x[1]))]), end };
}

function* tar(b) {
  let long = "";
  for (let o = 0; o + 512 <= b.length;) {
    if (!b[o]) { o += 512; continue; }
    if (ascii(b, o + 257, 5) !== "ustar") return;
    const size = Math.max(0, parseInt(ascii(b, o + 124, 12).trim() || "0", 8) || 0), t = String.fromCharCode(b[o + 156]), pre = ascii(b, o + 345, 155), d = b.subarray(o + 512, o + 512 + size);
    if (t === "L") long = ascii(d, 0, size); else { if (t === "0" || t === "\0") yield ["/" + (long || (pre ? pre + "/" : "") + ascii(b, o, 100)), d]; long = ""; }
    o += 512 + Math.ceil(size / 512) * 512;
  }
}

function* cpio(b) {
  for (let o = 0; o + 110 <= b.length;) {
    if (!/^07070[12]$/.test(ascii(b, o, 6))) return;
    const h = i => parseInt(ascii(b, o + 6 + i * 8, 8), 16), size = h(6), n = h(11), name = ascii(b, o + 110, n - 1), at = o + 110 + n + 3 & ~3;
    if (name === "TRAILER!!!" || !(n > 0) || !(size >= 0) || at + size > b.length) return;
    if (size && (h(1) & 0xf000) === 0x8000) yield ["/" + name, b.subarray(at, at + size)];
    o = at + size + 3 & ~3;
  }
}

/* ---------- finding them ---------- */

// Returns the containers that start in b: { kind, at, end, files } where files is an iterable of [path, bytes].
function* containers(b) {
  const n = b.length;
  for (let i = 0; i + 16 < n; i++) {
    let r = null; const c = b[i];
    try {
      if (c === 0x68 && b[i + 1] === 0x73 && b[i + 2] === 0x71 && b[i + 3] === 0x73 && u16(b, i + 28) === 4) r = { kind: "squashfs", end: i + u64(b, i + 40), files: squashfs(b.subarray(i)) };
      else if (c === 0xfd && b32(b, i) === 0xfd377a58 && b[i + 4] === 0x5a && b[i + 5] === 0 && b[i + 6] === 0) { const x = unxz(b, i); r = { kind: "xz", end: x.end, files: [["", x.data]] }; }
      else if (c === 0x1f && b[i + 1] === 0x8b && b[i + 2] === 8 && b[i + 3] < 32 && (b[i + 8] === 0 || b[i + 8] === 2 || b[i + 8] === 4) && (b[i + 9] < 14 || b[i + 9] === 255)) {
        let h = i + 10; if (b[i + 3] & 4) h += 2 + u16(b, h); if (b[i + 3] & 8) while (b[h++]); if (b[i + 3] & 16) while (b[h++]); if (b[i + 3] & 2) h += 2;
        const d = i === 0 ? gunzipSync(b) : inflate(b.subarray(h)); if (d.length > 64) r = { kind: "gzip", end: i + 18, files: [["", d]] };
      }
      else if (c === 0x5d && b[i + 1] === 0 && b[i + 2] === 0 && b[i + 5] !== undefined && (u32(b, i + 9) === 0 || u32(b, i + 5) === 0xffffffff)) { // .lzma: props, dictionary, size
        const dict = u32(b, i + 1), size = u32(b, i + 5); if (dict >= 1 << 16 && dict <= 1 << 26 && Math.log2(dict) % 1 === 0 && (size === 0xffffffff || size > 4096 && size < MAX_ONE) && b[i + 13] === 0) { const d = unlzma(b.subarray(i), { allowTrailingData: true }); r = { kind: "lzma", end: i + 14, files: [["", d]] }; }
      }
      else if (c === 0x28 && b[i + 1] === 0xb5 && b[i + 2] === 0x2f && b[i + 3] === 0xfd && b[i + 4] & 0xe4) { const e = i + zstdLength(b.subarray(i)), d = unzstd(b.subarray(i, e)); r = { kind: "zstd", end: e, files: [["", d]] }; }
      else if (c === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 3 && b[i + 3] === 4 && i < 65536) r = { kind: "zip", end: n, files: Object.entries(unzipSync(b.subarray(i), { filter: f => f.originalSize < MAX_ONE })) };
      else if (c === 0x55 && b32(b, i) === 0x55424923 && b[i + 4] === 1) { const u = ubi(b.subarray(i)); r = { kind: "ubi", end: i + u.end, files: u.vols }; }
      else if (c === 0x89 && b32(b, i) === 0x894c5a4f && b32(b, i + 4) === 0x000d0a1a) { const x = lzop(b.subarray(i)); r = { kind: "lzo", end: i + x.end, files: [["", x.data]] }; }
      else if (c === 0x53 && b[i + 1] === 0xef && i >= 1080 && u32(b, i - 32) < 7 && (u16(b, i + 2) - 1 >>> 0) < 4 && u32(b, i - 56) > 11 && u32(b, i - 36) === (u32(b, i - 32) ? 0 : 1)) { const at = i - 1080, len = u32(b, i - 52) * (1024 << u32(b, i - 32)); if (at + len <= n + 65536) r = { kind: "ext4", at, end: at + len, files: ext4(b.subarray(at, at + len)) }; }
      else if (c === 0x31 && u32(b, i) === 0x06101831 && b[i + 20] === 6) r = { kind: "ubifs", end: n, files: ubifs(b.subarray(i)) };
      else if ((c === 0x85 && b[i + 1] === 0x19 || c === 0x19 && b[i + 1] === 0x85) && (i & 3) === 0 && jffsNode(b, i)) r = { kind: "jffs2", end: n, files: jffs2(b.subarray(i)) };
      else if (c === 0x75 && i >= 257 && ascii(b, i, 5) === "ustar") { const files = [...tar(b.subarray(i - 257))]; if (files.length) r = { kind: "tar", end: n, files }; }
      else if (c === 0x30 && /^07070[12]$/.test(ascii(b, i, 6))) { const files = [...cpio(b.subarray(i))]; if (files.length) r = { kind: "cpio", end: n, files }; }
    } catch { r = null; }
    if (r) { yield { at: i, ...r }; i = Math.max(i, Math.min(r.end, n) - 1); }
  }
}
function jffsNode(b, i) { const le = b[i] === 0x85, t = le ? u16(b, i + 2) : b[i + 2] << 8 | b[i + 3], len = le ? u32(b, i + 4) : b32(b, i + 4); return (t === 0xe001 || t === 0xe002 || t === 0x2003 || t === 0x2004) && len >= 12 && len < 70000; }

// Walks everything inside b. visit(path, bytes, isLeaf) gets every file and every raw stream.
export function walk(b, visit, state = { out: 0, kinds: new Set(), files: 0, stopped: false }, path = "", depth = 0) {
  let inside = 0;
  if (depth < 7) for (const c of containers(b)) {
    let got = 0;
    try {
      for (const [name, data] of c.files) {
        if (state.out + data.length > MAX_OUT) { state.stopped = true; return state; }
        got++; state.out += data.length; state.files++;
        const p = `${path}${path || name ? "" : "image"}${name.startsWith("/") ? name : name ? "/" + name : ` > ${c.kind}@${c.at}`}`;
        // programs and text inside a file system are read as they are; only something that can hold a file system is opened again
        if (["squashfs", "ubifs", "jffs2", "cpio", "ext4"].includes(c.kind) && !holds(data) && !/\/([bz]|u)?Image[^/]*$|\/vmlinu[xz][^/]*$|\.(itb|swu|squashfs|sqfs|ubi|ubifs|ext4|img)$/.test(name)) visit(p, data); else walk(data, visit, state, p, depth + 1);
      }
    } catch { /* what came out before the damage still counts */ }
    if (got) { state.kinds.add(c.kind); inside++; }
  }
  visit(path || "image", b, inside);
  return state;
}
const holds = b => b.length > 64 && (b32(b, 0) === 0xfd377a58 || b[0] === 0x1f && b[1] === 0x8b || b32(b, 0) === 0x504b0304 || b32(b, 0) === 0x68737173 || b32(b, 0) === 0x27051956 || b32(b, 0) === 0xd00dfeed || b32(b, 0) === 0x55424923);
