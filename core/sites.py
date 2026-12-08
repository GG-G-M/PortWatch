# PortWatch site profiles - one database per network
"""Pick the right database for the network this machine is on.

PortWatch identifies a device by its IP address, and an IP is only unique
inside one network. A laptop that carries a single database from home to the
lab would merge two different machines that happen to share an address (both
networks are usually 192.168.1.x), mixing allowlists, findings and history.

So every network gets its own profile folder. A profile is chosen by a
fingerprint: the Wi-Fi SSID when there is one, plus the subnet and gateway.
The app creates a profile the first time it sees a network and reuses it
every time after - the operator never has to make a folder by hand.

Layout under the program folder:

    sites/
      home-a1b2c3/    portwatch.db, secret_key, site.json
      lab-9f8e7d/     ...
      hotspot-4c5d6e/ ...

This module is deliberately dependency-free: the launcher imports it before
`config`, so it must not pull in anything that reads the database path.
"""
import hashlib
import json
import os
import re
import time

SITE_FILE = "site.json"
DATABASE_FILE = "portwatch.db"


def now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


# Older call site kept working; `now` is the public name the launcher uses.
_now = now


def fingerprint(info):
    """The stable description of one network."""
    return {
        "ssid": (info.get("ssid") or "").strip(),
        "subnet": info.get("subnet") or "",
        "gateway": info.get("gateway") or "",
        "adapter": info.get("adapter") or "",
        "prefix": info.get("prefix") or 24,
        "wireless": bool(info.get("wireless")),
        "virtual": bool(info.get("virtual")),
    }


def key(fp):
    """The value two profiles must share to be considered the same network.

    SSID is the strongest discriminator on Wi-Fi. Ethernet has no SSID, so
    subnet + gateway is all it can offer - which is why two identical wired
    labs can collide, and why `--site` exists.
    """
    return "\x1f".join([
        (fp.get("ssid") or "").lower().strip(),
        fp.get("subnet") or "",
        fp.get("gateway") or "",
    ])


def default_name(fp):
    if fp.get("ssid"):
        return fp["ssid"]
    subnet = fp.get("subnet") or "network"
    return "Network " + subnet


def slug(text, fallback="site"):
    text = re.sub(r"[^A-Za-z0-9._-]+", "-", (text or "").strip())
    text = text.strip("-._")
    return (text[:32] or fallback).lower()


def short_id(fp):
    return hashlib.sha256(key(fp).encode("utf-8")).hexdigest()[:6]


def read_meta(site_dir):
    try:
        with open(os.path.join(site_dir, SITE_FILE), "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def write_meta(site_dir, meta):
    os.makedirs(site_dir, exist_ok=True)
    path = os.path.join(site_dir, SITE_FILE)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)


def list_sites(root):
    """Every profile under `root`, with its folder added as `_dir`."""
    sites = []
    if not os.path.isdir(root):
        return sites
    for name in sorted(os.listdir(root)):
        folder = os.path.join(root, name)
        if not os.path.isdir(folder):
            continue
        meta = read_meta(folder)
        if meta:
            meta["_dir"] = folder
            sites.append(meta)
    return sites


def find_existing(root, info):
    """The profile matching this network, or None. Never creates anything."""
    wanted = key(fingerprint(info))
    for meta in list_sites(root):
        if key(meta.get("fingerprint") or {}) == wanted:
            return meta
    return None


def find_or_create(root, info):
    """Profile for this network, creating it on first visit.

    Returns (site_dir, meta, created). `created` is True when this network had
    no database yet, which is the signal the launcher uses to say "new network
    detected" instead of "using the existing database".
    """
    fp = fingerprint(info)
    wanted = key(fp)

    for meta in list_sites(root):
        if key(meta.get("fingerprint") or {}) == wanted:
            meta["last_seen"] = _now()
            write_meta(meta["_dir"], {k: v for k, v in meta.items() if k != "_dir"})
            return meta["_dir"], meta, False

    name = default_name(fp)
    base = slug(name)
    site_dir = os.path.join(root, f"{base}-{short_id(fp)}")
    suffix = 2
    while os.path.isdir(site_dir) and read_meta(site_dir) is None:
        site_dir = os.path.join(root, f"{base}-{short_id(fp)}-{suffix}")
        suffix += 1

    created = not os.path.exists(os.path.join(site_dir, DATABASE_FILE))
    meta = {
        "name": name,
        "fingerprint": fp,
        "created": _now(),
        "last_seen": _now(),
    }
    os.makedirs(site_dir, exist_ok=True)
    write_meta(site_dir, meta)
    return site_dir, meta, created


def find_by_name(root, name):
    """A profile whose folder or display name matches `name` (case-insensitive)."""
    wanted = (name or "").strip().lower()
    for meta in list_sites(root):
        if wanted in ((meta.get("name") or "").lower(),
                      os.path.basename(meta["_dir"]).lower()):
            return meta
    return None


def describe(meta):
    """One line explaining which network a profile belongs to."""
    fp = meta.get("fingerprint") or {}
    bits = [fp.get("subnet") or "unknown range"]
    if fp.get("ssid"):
        bits.append(f'Wi-Fi "{fp["ssid"]}"')
    if fp.get("gateway"):
        bits.append("gateway " + fp["gateway"])
    return " | ".join(bits)