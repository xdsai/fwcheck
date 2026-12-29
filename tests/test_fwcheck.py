import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from fwcheck import cli, detect, match, sbom, unpack

HERE = os.path.dirname(__file__)
ITEMS = [{"cve": "CVE-1", "name": "kernel hole", "added": "2026-01-01", "sources": ["cisa"], "ranges": [["linux", "linux_kernel", "5.0", True, "5.4.100", False]]},
         {"cve": "CVE-2", "name": "openssl hole", "added": "2026-01-02", "sources": ["eu"], "ranges": [["openssl", "openssl", "1.0.1", True, "1.0.1g", False]]}]


class T(unittest.TestCase):
    def test_vectors(self):
        v = json.load(open(os.path.join(HERE, "vectors.json")))
        for a, b, want in v["compare"]:
            self.assertEqual(match.compare(a, b), want, (a, b))
        for ver, rng, want in v["range"]:
            self.assertEqual(match.in_range(ver, rng), want, (ver, rng))
        for n, want in v["normalise"]:
            self.assertEqual(match.normalise(n), want, n)

    def test_match(self):
        r = match.match([{"name": "linux", "version": "5.4.55"}, {"name": "kernel", "version": "5.4.55-1-abc"}, {"name": "libopenssl1.0", "version": "1.0.1e-4"}, {"name": "openssl", "version": "1.0.1g"}], ITEMS)
        self.assertEqual([(x["cve"], x["fixed_in"]) for x in r], [("CVE-2", "1.0.1g"), ("CVE-1", "5.4.100")])

    def tree(self, d):
        os.makedirs(d + "/usr/lib/opkg")
        open(d + "/usr/lib/opkg/status", "w").write("Package: dropbear\nVersion: 2025.89-8\n\nPackage: kmod-usb\nVersion: 5\n\nPackage: libopenssl3\nVersion: 3.5.9-6")
        open(d + "/vmlinux", "wb").write(b"\x00\x01Linux version 5.4.55 (gcc)\x00")
        os.symlink("/etc/passwd", d + "/link")

    def test_tree_and_cli(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(d + "/r")
            self.tree(d + "/r")
            found, files = detect.scan_tree(d + "/r")
            self.assertEqual([(c["name"], c["version"]) for c in found], [("dropbear", "2025.89-8"), ("libopenssl3", "3.5.9-6"), ("linux", "5.4.55")])
            self.assertEqual(files, 2)
            json.dump({"generated": "2026-12-26T00:00:00Z", "items": ITEMS}, open(d + "/l.json", "w"))
            o = io.StringIO()
            with redirect_stdout(o):
                self.assertEqual(cli.main([d + "/r", "--list", d + "/l.json", "--sbom", d + "/s.json", "--push", "Router", "--dry-run"]), 1)
            t = o.getvalue()
            self.assertIn("CVE-1", t)
            self.assertIn("INCOMPLETE", t)
            self.assertNotIn("where", t.split("--push would send")[1])  # file paths never leave the machine
            self.assertEqual(sorted((c["name"], c["version"]) for c in sbom.read(json.load(open(d + "/s.json")))), [(c["name"], c["version"]) for c in found])

    def test_mentions_are_not_copies(self):
        def found(b):
            return {k: [v.decode() for v in rx.findall(b)] for k, rx in detect.STRINGS.items() if rx.findall(b)}
        self.assertEqual(found(b"OpenSSH_6.6*,OpenSSH_6.7\0needs OpenSSL 1.1.1 or later"), {})
        self.assertEqual(found(b"SSH-2.0-OpenSSH_8.4p1\0OpenSSL 1.0.2k-fips  26 Jan 2017\0OpenSSL 3.5.9 7 Apr 2026"), {"openssl": ["1.0.2k", "3.5.9"], "openssh": ["8.4p1"]})

    def test_versions_that_stand_alone(self):
        with tempfile.TemporaryDirectory() as d:
            def put(name, data):
                os.makedirs(os.path.dirname(f"{d}/{name}"), exist_ok=True)
                with open(f"{d}/{name}", "wb") as f:
                    f.write(data)
            put("sbin/pppd", b"\x7fELF\0pppd version %s\0002.5.2\0")
            put("sbin/dropbear", b"\x7fELF\0Dropbear SSH client v%s\0002022.82\0002023.11\0")  # two candidates: say nothing
            put("bin/app", b"\x7fELF\0json_loadf\0jsonrpc\0002.0\0")  # only uses jansson, and 2.0 is JSON-RPC's
            put("doc/readme", b"pppd version %s\0002.4.0\0")  # not a program
            put("usr/lib/libmbedtls.so.3.6.8", b"x")
            put("usr/lib/libssl.so.1.1", b"x")
            put("lib/modules/6.12.122/a.ko", b"x")
            self.assertEqual([(c["name"], c["version"]) for c in detect.scan_tree(d)[0]], [("linux", "6.12.122"), ("mbedtls", "3.6.8"), ("pppd", "2.5.2")])

    def test_nothing_found_is_not_clean(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(d + "/r")
            open(d + "/r/x", "wb").write(b"nothing")
            json.dump({"generated": "2026-12-26T00:00:00Z", "items": ITEMS}, open(d + "/l.json", "w"))
            o = io.StringIO()
            with redirect_stdout(o):
                self.assertEqual(cli.main([d + "/r", "--list", d + "/l.json"]), 2)
            self.assertIn("does not mean the firmware is clean", o.getvalue())

    def test_spdx_and_bad_file(self):
        self.assertEqual(sbom.read({"spdxVersion": "SPDX-2.3", "packages": [{"name": "a", "versionInfo": "1"}, {"name": "b"}]}), [{"name": "a", "version": "1"}])
        with self.assertRaises(ValueError):
            sbom.read({"hello": 1})

    def test_a_crashed_unpacker_is_an_error_not_a_result(self):
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "unblob")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\necho boom; exit 1\n")
            os.chmod(fake, 0o755)
            with open(d + "/fw.bin", "wb") as f:
                f.write(os.urandom(5000))
            old = os.environ["PATH"]
            os.environ["PATH"] = d + ":" + old
            try:
                with self.assertRaises(unpack.Failed):
                    cli.components_of(d + "/fw.bin")
            finally:
                os.environ["PATH"] = old

    def test_distribution_fixes_are_mentioned(self):
        hit = lambda v: [{"cve": "CVE-2021-3156", "component": "sudo", "version": v, "fixed_in": "1.9.5", "sources": ["cisa"], "name": "x", "kernel": False}]
        part = lambda v, how: [{"name": "sudo", "version": v, "how": how, "where": "x"}]
        v = "1.8.19p1-2.1+deb9u3"
        self.assertIn("Distributions such as", cli.text(part(v, "package list"), hit(v), None, "2026-12-26"))
        self.assertNotIn("Distributions such as", cli.text(part("1.8.19", "version text"), hit("1.8.19"), None, "2026-12-26"))

    def test_openssl_build_note_is_not_a_copy(self):
        elf = b"\x7fELF" + b"\0" * 60
        with tempfile.TemporaryDirectory() as d:
            put = lambda n, b: open(os.path.join(d, n), "wb").write(elf + b + b"\0")
            versions = lambda: [c["version"] for c in detect.scan_tree(d)[0] if c["name"] == "openssl"]
            put("stunnel", b"libcrypto.so.1.1\0OpenSSL 1.1.1d  10 Sep 2019")
            self.assertEqual(versions(), ["1.1.1d"])  # the only hint there is
            put("libcrypto.so.1.1", b"OpenSSL 1.1.1w  11 Sep 2023")
            self.assertEqual(versions(), ["1.1.1w"])
            put("vpn", b"OpenSSL 1.0.2a 19 Mar 2015")  # built in, loads nothing
            self.assertEqual(versions(), ["1.0.2a", "1.1.1w"])

    def test_unwritable_sbom_target_is_caught_before_the_scan(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIsNone(cli.cannot_write(d + "/sbom.json"))
            self.assertIn("is a folder", cli.cannot_write(d))
            self.assertIn("no folder", cli.cannot_write(d + "/nope/sbom.json"))
            real, os.access = os.access, lambda *a: False
            try:
                self.assertIn("--user", cli.cannot_write(d + "/sbom.json"))
            finally:
                os.access = real

    def test_a_java_ssh_client_is_not_openssh(self):
        with tempfile.TemporaryDirectory() as d:
            open(d + "/RemoteIdentificationFactory.class", "wb").write(b"\xca\xfe\xba\xbe\0\0\0\x31OpenSSH_3.4p1\0")
            self.assertEqual(detect.scan_tree(d)[0], [])
            open(d + "/sshd", "wb").write(b"\x7fELF\0OpenSSH_8.4p1\0")
            self.assertEqual([c["version"] for c in detect.scan_tree(d)[0]], ["8.4p1"])

    def test_entropy(self):
        with tempfile.NamedTemporaryFile() as f:
            f.write(os.urandom(300000))
            f.flush()
            self.assertTrue(unpack.looks_encrypted(f.name))
        with tempfile.NamedTemporaryFile() as f:
            f.write(b"hello world " * 9000)
            f.flush()
            self.assertFalse(unpack.looks_encrypted(f.name))


if __name__ == "__main__":
    unittest.main()
