"""Rebuild the PortWatch icon and web logo from the master mark.

`PortWatch.png` (1024x1024) in this folder is the single source of truth for the
logo - the ring-of-ports mark. Replace that file to change the brand, then run:

    python build_icon.py

It writes two derived files, so the .exe icon and the website logo can never
drift apart:

    PortWatch.ico                  multi-size Windows icon used by PortWatch.exe
    app\\static\\img\\portwatch.png  favicon + sidebar brand mark

Build-time only: it needs Pillow (`python -m pip install pillow`), which the app
itself does not. `build_exe.ps1` runs it before every PyInstaller build.
"""
import os
import sys

try:
    from PIL import Image
except ImportError:
    sys.exit("Pillow is required: python -m pip install pillow")

REPO = os.path.dirname(os.path.abspath(__file__))
MASTER = os.path.join(REPO, "PortWatch.png")
ICO = os.path.join(REPO, "PortWatch.ico")
WEB = os.path.join(REPO, "app", "static", "img", "portwatch.png")

SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]

if not os.path.exists(MASTER):
    sys.exit(f"Master logo not found: {MASTER}")

im = Image.open(MASTER).convert("RGBA")

im.save(ICO, format="ICO", sizes=SIZES)

os.makedirs(os.path.dirname(WEB), exist_ok=True)
im.resize((256, 256), Image.LANCZOS).save(WEB, format="PNG", optimize=True)

print(f"[icon] wrote {os.path.basename(ICO)} and app/static/img/portwatch.png from {os.path.basename(MASTER)}")
