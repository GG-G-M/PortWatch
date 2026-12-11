# PortWatch double-click launcher
"""The entry point PyInstaller freezes into PortWatch.exe.

Double-clicking the .exe does what start.bat used to do, with no Python and
no console command needed:

  1. work out which network this is and open the database for it,
  2. create and seed that database on the very first visit,
  3. print the local (and, if enabled, LAN) address,
  4. open the browser on that address,
  5. serve the app with waitress until Ctrl+C.

**One database per network.** Devices are identified by IP address, and an IP
only means one machine inside one network. So the launcher keeps a profile per
network under `sites\\` (see core/sites.py) and prints which one it opened and
whether it had to create it. Use a phone hotspot, the lab, or home and you get
three databases that never mix.

It keeps a visible console on purpose: the profile it chose and the address it
printed are how you know what you are looking at. Ctrl+C stops it.

Configuration is by environment variable, as before:
    BIND_HOST=127.0.0.1         keep it local-only (default is 0.0.0.0, i.e. the LAN)
    BIND_PORT=5091             the port to listen on (default 5091)
    PORTWATCH_DATA_DIR=<dir>   force a profile folder instead of detecting one
    PORTWATCH_NO_BROWSER=1     do not open the browser
"""
import argparse
import os
import socket
import sys
import threading
import time
import webbrowser


def _base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def _free_port(host: str, preferred: int, tries: int = 25) -> int:
    """First free TCP port at or after `preferred`.

    The default is 5091, but a demo machine may already have something there
    (on this PC the Lasaya app owns 5091). Falling forward a port or two means
    a double-click still starts instead of dying with a bind error.
    """
    for candidate in range(preferred, preferred + tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            # Deliberately no SO_REUSEADDR: on Windows that flag lets a probe
            # bind a port another process is already using, which would hide
            # the very clash we are trying to detect.
            try:
                probe.bind((host if host != "0.0.0.0" else "0.0.0.0", candidate))
            except OSError:
                continue
        return candidate
    return preferred


def _lan_ip() -> str:
    """Best-effort LAN address of this machine, without sending a packet."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]  # the local address, see getsockname
        except OSError:
            return ""


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(add_help=True, description="Start PortWatch.")
    parser.add_argument("--site", help="use the profile with this name instead of detecting")
    parser.add_argument("--data", help="use this folder for the database instead of detecting")
    parser.add_argument("--list-sites", action="store_true",
                        help="list the network profiles and exit")
    return parser.parse_args(argv)


def _adopt_legacy(base: str, site_dir: str, meta: dict, sites) -> bool:
    """Copy the old `instance\\` database into a brand-new first profile.

    Only ever runs for the first profile, and only when there was no other
    profile before it. Copying home data into the lab profile would be exactly
    the mix-up this design exists to prevent.
    """
    legacy = os.path.join(base, "instance")
    legacy_db = os.path.join(legacy, "portwatch.db")
    if not os.path.exists(legacy_db):
        return False
    import shutil
    for name in ("portwatch.db", "portwatch.db-wal", "portwatch.db-shm",
                 "secret_key", "gate_rejections.log", "findings_export.csv"):
        source = os.path.join(legacy, name)
        if os.path.exists(source):
            shutil.copy2(source, os.path.join(site_dir, name))
    meta["adopted_from"] = "instance"
    meta["last_seen"] = sites.now()
    sites.write_meta(site_dir, meta)
    return True


def _resolve_site(args):
    """Pick the profile for this network. Runs before config is imported."""
    from core import netinfo, sites

    base = _base_dir()

    # 1. An explicit folder wins over detection (--data or PORTWATCH_DATA_DIR).
    override = args.data or os.environ.get("PORTWATCH_DATA_DIR")
    if override:
        folder = os.path.abspath(override)
        os.makedirs(folder, exist_ok=True)
        meta = sites.read_meta(folder) or {"name": "Custom folder", "fingerprint": {}}
        return folder, meta, False, "override", None, False

    root = os.path.join(base, "sites")

    # 2. A profile chosen by name (--site home).
    if args.site:
        meta = sites.find_by_name(root, args.site)
        if meta is None:
            available = ", ".join(m.get("name", "?") for m in sites.list_sites(root)) or "none yet"
            raise SystemExit(f'No profile named "{args.site}". Available: {available}.')
        return meta["_dir"], meta, False, "named", None, False

    # 3. Normal start: detect the network and open (or create) its profile.
    info = netinfo.interface_info()
    existed_before = bool(sites.list_sites(root))
    site_dir, meta, created = sites.find_or_create(root, info)
    adopted = False
    if created and not existed_before:
        adopted = _adopt_legacy(base, site_dir, meta, sites)
    return site_dir, meta, created, "detected", info, adopted


def _print_profile(site_dir, meta, created, source, info, adopted):
    name = meta.get("name") or "Unnamed network"
    fp = meta.get("fingerprint") or {}
    print()
    print(f"[PortWatch] Database: {name}")

    if source == "detected":
        print(f"[PortWatch] Network:  {fp.get('subnet') or 'unknown range'}"
              + (f'  via {fp.get("adapter")}' if fp.get("adapter") else "")
              + (f'  gateway {fp["gateway"]}' if fp.get("gateway") else "")
              + (f'  SSID "{fp["ssid"]}"' if fp.get("ssid") else ""))
        if created:
            if adopted:
                print("[PortWatch] First time on this network - adopted the existing database into it.")
            else:
                print("[PortWatch] NEW network - no database existed for it, so one was created.")
        else:
            print("[PortWatch] This network already has a database - using it "
                  f"(last used {meta.get('last_seen') or 'earlier'}).")
    else:
        print(f"[PortWatch] Profile chosen: {source} (network detection skipped).")
        if info and key_mismatch(fp, info):
            print("[PortWatch] WARNING: this folder was last used on a different network. "
                  "Devices are tracked by IP, so check that this is the database you want.")
    print(f"[PortWatch] Folder:   {site_dir}")


def key_mismatch(fp, info):
    from core import sites
    stored = sites.key(fp or {})
    current = sites.key(sites.fingerprint(info))
    return stored != current


def _list_sites(base):
    from core import sites
    root = os.path.join(base, "sites")
    entries = sites.list_sites(root)
    if not entries:
        print("No network profiles yet. (They are created on the first start.)")
        return
    print("Network profiles (one database each):")
    for meta in entries:
        print(f"  {meta.get('name', '?'):<28} {sites.describe(meta)}")
        print(f"  {'':<28} last used {meta.get('last_seen') or '?'}  ->  {meta['_dir']}")


def main(argv=None) -> int:
    # Flush every line as it is printed. Double-clicked, the console is a real
    # TTY and this is already the default; redirected to a file it is not, and
    # a buffered banner makes the launcher look like it did nothing.
    try:
        sys.stdout.reconfigure(line_buffering=True)
        sys.stderr.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass

    args = _parse_args(argv)
    base = _base_dir()

    if args.list_sites:
        _list_sites(base)
        return 0

    site_dir, meta, created, source, info, adopted = _resolve_site(args)

    # Point config at the chosen profile *before* importing it: config computes
    # the database path when the module loads.
    os.environ["PORTWATCH_DATA_DIR"] = site_dir

    # Bind to the LAN by default, so the topbar Share / QR sheet works the
    # moment the .exe is double-clicked: a phone on the same Wi-Fi can open the
    # printed address or scan the code with no extra setup. Set BIND_HOST=
    # 127.0.0.1 before launching to keep it local-only. This runs *before*
    # `config` is imported so Config.BIND_HOST - which the Share sheet reads to
    # decide whether a phone can reach it - agrees with the socket we bind.
    os.environ.setdefault("BIND_HOST", "0.0.0.0")

    from config import Config
    os.makedirs(Config.INSTANCE_DIR, exist_ok=True)

    print("=" * 44)
    print("            PortWatch Launcher")
    print("=" * 44)
    _print_profile(site_dir, meta, created, source, info, adopted)

    if not os.path.exists(Config.DATABASE):
        print()
        print("[PortWatch] Creating and seeding the database for this network...")
        from seed import seed
        seed()
        print("[PortWatch] Setup complete.")
    else:
        print("[PortWatch] Existing data found - nothing was reset.")

    # Import the app after seeding: importing `app` builds the Flask app and
    # applies the schema, so the database exists and is current by now.
    from app import app as flask_app

    host = os.environ.get("BIND_HOST", "127.0.0.1")
    try:
        wanted = int(os.environ.get("BIND_PORT", str(Config.BIND_PORT)))
    except ValueError:
        wanted = Config.BIND_PORT
    port = _free_port(host, wanted)
    if port != wanted:
        print(f"[PortWatch] Port {wanted} is busy; using {port} instead.")

    local_url = f"http://127.0.0.1:{port}"
    print()
    print(f"[PortWatch] Local access:   {local_url}")
    responder = None
    if host == "0.0.0.0":
        lan = _lan_ip()
        if lan:
            print(f"[PortWatch] Network access: http://{lan}:{port}")
            name = (os.environ.get("PORTWATCH_NAME") or "portwatch").strip() or "portwatch"
            from core import mdns
            responder = mdns.start(name, lan)
            if responder is not None:
                print(f"[PortWatch] Name access:    http://{name}.local:{port}")
                print("[PortWatch] The name works on iPhone, iPad, Mac and Windows. "
                      "Some Android browsers cannot use it - use the IP above there.")
            print("[PortWatch] Open one of those addresses on a phone or another PC on this network.")
            print("[PortWatch] Anyone on this Wi-Fi can reach it - change the admin password "
                  "(default admin / admin123).")
        else:
            print("[PortWatch] Network access: (no IPv4 address detected)")
    else:
        print("[PortWatch] LAN access is off (BIND_HOST is localhost only).")
        print("[PortWatch] Set BIND_HOST=0.0.0.0 before launching to let phones on this network in.")
    print("[PortWatch] Press Ctrl+C to stop")
    print()

    def open_browser():
        time.sleep(1.2)
        try:
            webbrowser.open(local_url)
        except Exception:
            pass

    if os.environ.get("PORTWATCH_NO_BROWSER") != "1":
        threading.Thread(target=open_browser, daemon=True, name="portwatch-open").start()

    from waitress import serve
    try:
        serve(flask_app, host=host, port=port, threads=8)
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        print(f"\n[PortWatch] Could not start the server: {exc}")
        try:
            input("Press Enter to close...")
        except EOFError:
            pass
        return 1
    finally:
        if responder is not None:
            responder.stop()

    print("\n[PortWatch] Stopped. The database is in:")
    print(f"           {Config.DATABASE}")
    # Double-clicked, stdin and stdout are both the console, so wait before the
    # window closes and the operator loses the message. Redirected output (a
    # test harness, a log file) is not a terminal, so nothing blocks.
    try:
        if sys.stdin and sys.stdin.isatty() and sys.stdout.isatty():
            input("Press Enter to close...")
    except (EOFError, OSError):
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())