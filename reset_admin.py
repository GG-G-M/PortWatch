# PortWatch local administrator recovery
"""Reset an account password from the machine that hosts PortWatch.

This is the recovery path for an on-premise instance: whoever can open this
folder on this PC can reset a password. Nobody on the network can.

Because PortWatch keeps one database per network, the reset has to happen on
the *right* database. This script resolves the site the same way the launcher
does - detected network first - so `python reset_admin.py` with no arguments
resets the account in the database for the network you are on.

    python reset_admin.py                 # admin, on this network's database
    python reset_admin.py labtech         # another account, same database
    python reset_admin.py --site home     # a named profile
    python reset_admin.py --data <dir>    # an explicit folder
    python reset_admin.py --list-sites    # show what is available
"""
import argparse
import getpass
import os
import sys


def _base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def resolve_data_dir(args) -> str:
    """Pick the database folder, mirroring the launcher's precedence.

    Imported lazily: `config` pins the database path when the module loads, so
    the folder must be chosen and exported *before* config is imported.
    """
    base = _base_dir()
    from core import netinfo, sites

    if args.data:
        return os.path.abspath(args.data)

    root = os.path.join(base, "sites")
    if args.site:
        meta = sites.find_by_name(root, args.site)
        if meta is None:
            available = ", ".join(m.get("name", "?") for m in sites.list_sites(root)) or "none yet"
            raise SystemExit(f'No profile named "{args.site}". Available: {available}.')
        return meta["_dir"]

    # Normal case: match the network this machine is on. Never create a profile
    # here - a reset on a brand-new empty database would be a confusing no-op.
    try:
        info = netinfo.interface_info()
        meta = sites.find_existing(root, info)
        if meta:
            return meta["_dir"]
    except Exception:
        pass

    # No detected profile. Fall back to the legacy instance folder, then to the
    # only profile if exactly one exists (the common single-network install).
    legacy = os.path.join(base, "instance")
    if os.path.exists(os.path.join(legacy, "portwatch.db")):
        return legacy
    existing = sites.list_sites(root)
    if len(existing) == 1:
        return existing[0]["_dir"]
    return legacy


def list_sites(base: str) -> None:
    from core import sites
    root = os.path.join(base, "sites")
    entries = sites.list_sites(root)
    if not entries:
        print("No network profiles yet. (They are created on the first start.)")
        return
    print("Network profiles (one database each):")
    for meta in entries:
        print(f"  {meta.get('name', '?'):<28} {sites.describe(meta)}")
        print(f"  {'':<28} ->  {meta['_dir']}")


def reset(db_path: str, username: str, password: str) -> bool:
    from app.auth import hash_password
    from core.db import DB
    db = DB(db_path)
    conn = db.connect()
    try:
        row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if row is None:
            return False
        pw_hash, salt = hash_password(password)
        conn.execute(
            "UPDATE users SET password_hash = ?, salt = ?, active = 1, "
            "must_change_password = 0 WHERE id = ?",
            (pw_hash, salt, row["id"]),
        )
        conn.commit()
    finally:
        conn.close()
    db.log_audit("PASSWORD_RESET", actor_id=None,
                 details={"username": username, "source": "local reset_admin.py",
                          "database": db_path})
    return True


def main():
    parser = argparse.ArgumentParser(description="Reset a PortWatch account password locally.")
    parser.add_argument("username", nargs="?", default="admin", help="account to reset (default: admin)")
    parser.add_argument("--site", help="use the profile with this name")
    parser.add_argument("--data", help="use this folder for the database")
    parser.add_argument("--list-sites", action="store_true", help="list the network profiles and exit")
    args = parser.parse_args()

    base = _base_dir()
    if args.list_sites:
        list_sites(base)
        return 0

    if not getattr(sys, "stdin", None) or not sys.stdin.isatty():
        print("This tool asks for a password interactively. Run it from a terminal.")
        return 1

    data_dir = resolve_data_dir(args)
    # Pin the database path before importing config, exactly like the launcher.
    os.environ["PORTWATCH_DATA_DIR"] = data_dir
    from config import Config

    print(f"PortWatch local password reset for '{args.username}'")
    print(f"Database: {Config.DATABASE}")
    print("This only works on the machine that hosts the PortWatch database.\n")

    if not os.path.exists(Config.DATABASE):
        print("No database at that path yet. Start PortWatch once, then try again.")
        return 1

    first = getpass.getpass("New password: ")
    if len(first) < 6:
        print("Password must be at least 6 characters. Nothing changed.")
        return 1
    second = getpass.getpass("Repeat password: ")
    if first != second:
        print("Passwords did not match. Nothing changed.")
        return 1

    if not reset(Config.DATABASE, args.username, first):
        print(f"No account named '{args.username}' on this database.")
        return 1

    print(f"Password updated for '{args.username}'. The account is also re-enabled.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
