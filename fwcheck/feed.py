"""Get the exploited vulnerability list. This is a plain download: nothing about your firmware is sent."""
import json
import os
import time
import urllib.request

URL = "https://fwcheck.com/data/exploited.json"
CACHE = os.path.join(os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")), "fwcheck", "exploited.json")


def load(path=None, max_age=6 * 3600, url=URL):
    if path:
        with open(path) as f:
            return json.load(f)
    if os.path.exists(CACHE) and time.time() - os.path.getmtime(CACHE) < max_age:
        with open(CACHE) as f:
            return json.load(f)
    req = urllib.request.Request(url, headers={"User-Agent": "fwcheck-cli"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = json.load(r)
    try:
        os.makedirs(os.path.dirname(CACHE), exist_ok=True)
        with open(CACHE + ".tmp", "w") as f:
            json.dump(data, f)
        os.replace(CACHE + ".tmp", CACHE)
    except OSError:
        pass  # a read-only home is fine, it just downloads again next time
    return data
