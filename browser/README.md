The check on <https://fwcheck.com>, which opens a firmware file inside the browser tab and uploads nothing.

- `unpack.js` opens zip, tar, cpio, gzip, xz, LZMA, LZO, zstd, squashfs 4, ext2-4, UBI, UBIFS and JFFS2
- `detect.js` looks for the same things as `fwcheck/detect.py`; `rules.json` is generated from that file
- `match.js` is `fwcheck/match.py` in JavaScript, tested against the same `tests/vectors.json`
- `worker.js` ties them together, `quick.js` is the page around it

It uses [fflate](https://github.com/101arrowz/fflate), [fzstd](https://github.com/101arrowz/fzstd) and [lzma1](https://www.npmjs.com/package/lzma1), all MIT. The site serves the bundled file as `/quick-worker.js`.
