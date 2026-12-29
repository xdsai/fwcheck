# fwcheck

Lists the software inside a firmware image and checks it against vulnerabilities that are known to be exploited, from the two official lists: CISA's and the EU's.

It runs on your machine. The firmware is never uploaded, by default nothing is sent at all, and the only thing it downloads is the vulnerability list.

## Try it without installing anything

Drop the file on <https://fwcheck.com>. That page opens it inside your browser and uploads nothing. It reads the common formats; the command below reads many more and has no size limit.

## Run it

```bash
docker run --rm -v "$PWD:/work" ghcr.io/xdsai/fwcheck firmware.bin
```

That image is built from this repository by GitHub Actions. For a version that never changes under you, use a number instead of the latest one: `ghcr.io/xdsai/fwcheck:0.1.2`. To build it yourself: `docker build -t fwcheck https://github.com/xdsai/fwcheck.git`.

To write a CycloneDX SBOM next to it:

```bash
docker run --rm -v "$PWD:/work" ghcr.io/xdsai/fwcheck firmware.bin --name "Router X" --release 2.4.1 --sbom sbom.json
```

If it says it can't write the file, your folder belongs to another user than the container's. Add `--user "$(id -u):$(id -g)"` right after `docker run`. In the Windows command prompt, write `%cd%` instead of `$PWD`.

It also takes an unpacked folder, or a CycloneDX or SPDX JSON file you already have.

### Without internet

Save <https://fwcheck.com/data/exploited.json> on any machine, copy it over, and cut the container off completely:

```bash
docker run --rm --network none -v "$PWD:/work" ghcr.io/xdsai/fwcheck firmware.bin --list exploited.json
```

## What the result means

- **A match** means a component's version falls in a range that a public exploited vulnerability affects. Someone still has to check whether your product is really affected.
- **Distribution packages** can be fixed already: Debian and OpenWrt patch holes without changing the main version, and the checker says so when a match comes from their package list.
- **Kernel matches** go by version number only. Build options and vendor patches decide the rest.
- **INCOMPLETE** means it couldn't see enough. Many vendors encrypt their downloads, and those can't be opened. No match on an incomplete result says nothing.
- It finds components by package lists and by version text in the files. It misses software that carries no version, and it doesn't look for unknown bugs.

Exit codes: `0` nothing matched, `1` something matched, `2` incomplete or failed.

## How good is it?

With a package list inside the firmware (OpenWrt, Debian), it reports that list, which is complete. Most vendor firmware has none, and then every tool has to guess from the files.

We measure that case. `tools/benchmark.py` takes four OpenWrt images from 2022 to 2024, ignores their package database, and compares the result with it: 30 of 38 third-party parts found with the right version, none with a wrong one. CI runs it on every change and fails if it gets worse. It counts 14 common parts that have an upstream version. It says nothing about parts we have no rule for.

## Being told about new ones

`--push "Router X"` sends component names and versions, never files or paths, to [fwcheck.com](https://fwcheck.com), which checks them again every hour. Add `--dry-run` to see exactly what would be sent. That service is paid; this tool is free and works without it.

## How it works

[unblob](https://github.com/onekey-sec/unblob) unpacks the image. `fwcheck/detect.py` reads package databases and looks for version strings. `fwcheck/match.py` compares versions with the ranges in NVD for every entry on the CISA and EU lists.

Missing a component? The rules are one line each in `detect.py`; pull requests are welcome.

Apache-2.0. Not legal advice.
