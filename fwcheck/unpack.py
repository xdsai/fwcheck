"""Unpack a firmware image with unblob (https://github.com/onekey-sec/unblob), locally."""
import math
import os
import shutil
import subprocess


class Missing(RuntimeError):
    pass


class Failed(RuntimeError):
    pass


def unpack(image, out, timeout=900):
    if not shutil.which("unblob"):
        raise Missing("unblob isn't installed here. Use the docker image, which has everything: see https://fwcheck.com/checker")
    tree = os.path.join(out, "tree")
    os.makedirs(tree, exist_ok=True)
    try:
        # unblob writes its log to the current folder, which may be read-only, so run it in the work folder
        r = subprocess.run(["unblob", "--log", os.path.join(out, "unblob.log"), "-e", tree, os.path.abspath(image)], cwd=out,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        return tree, False
    if r.returncode and not any(files for _, _, files in os.walk(tree)):
        raise Failed("the unpacker stopped with an error, so there is no result:\n" + r.stdout.decode("utf-8", "replace")[-800:])
    return tree, True


def looks_encrypted(path, sample=4_000_000):
    """High, even entropy in the middle of the file: encrypted, or compressed in a way we can't open."""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(max(0, size // 2 - sample // 2))
        b = f.read(sample)
    if not b:
        return False
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    return -sum(c / len(b) * math.log2(c / len(b)) for c in counts if c) > 7.98
