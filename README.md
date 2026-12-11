<p align="center">
  <img src="PortWatch.png" alt="PortWatch" width="112">
</p>

<h1 align="center">PortWatch</h1>

<p align="center">
  <strong>Open-port assessment and allowlist compliance for authorized laboratory networks.</strong><br>
  Discover a subnet, authorize the hosts you own, allow only the ports each device is supposed to
  expose, then scan and triage — every probe gated, every action audited, everything in one local database.
</p>

<p align="center">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Flask" src="https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white">
  <img alt="SQLite" src="https://img.shields.io/badge/SQLite-stdlib-003B57?logo=sqlite&logoColor=white">
  <img alt="Windows" src="https://img.shields.io/badge/runs_as-one_.exe-0078D4?logo=windows&logoColor=white">
</p>

---

## What it is

PortWatch scans **only** networks and hosts you are authorized to test. It runs as a small Flask app
with an SQLite database and a deliberately tiny, offline set of dependencies — no CDN, no cloud, no
account. On Windows it ships as a **single double-clickable `PortWatch.exe`** (PyInstaller), and it can
also run straight from Python.

Its whole point is the **scan gate**: a scan is refused unless the target is in a private range and is
both **registered and currently authorized**. Everything else is a finding to triage — not a stray probe.

- **Offline by design** — the QR encoder, icons and styles are vendored; nothing is fetched at runtime.
- **One database per network** — a profile folder per Wi-Fi/subnet, so the lab and home never mix.
- **Ships as one `.exe`** — no Python needed to run it; the portable Nmap stays optional and outside the bundle.
- **Phone-friendly** — the server binds to the LAN by default, and the top bar's **Share** button shows a QR code to open it on a phone.

<p align="center">
  <img src="screenshots/network-topology.png" alt="PortWatch on a home/lab network" width="560">
</p>

## Screenshots

<table>
  <tr>
    <td align="center" width="50%"><img src="screenshots/dashboard.png" alt="Dashboard"><br><sub><b>Dashboard</b> — the subnet you are watching, at a glance</sub></td>
    <td align="center" width="50%"><img src="screenshots/devices.png" alt="Devices"><br><sub><b>Devices</b> — registered, authorized, or rejected by the gate</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="screenshots/scan-results.png" alt="Scan results"><br><sub><b>Scan results</b> — allowed ports vs. everything else</sub></td>
    <td align="center"><img src="screenshots/finding-detail.png" alt="Finding detail"><br><sub><b>Finding detail</b> — what the service is, why it matters, what to do</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="screenshots/service-risk-table.png" alt="Service risk table"><br><sub><b>Risk table</b> — admin-tunable severity scores</sub></td>
    <td align="center"><img src="screenshots/share-qr.png" alt="Share / QR sheet"><br><sub><b>Share</b> — point the phone camera at the code</sub></td>
  </tr>
</table>

---

## Quick start

### The normal way (Windows, no Python)

1. Grab **`PortWatch.exe`** and keep it in a folder next to a `tools\` folder (Nmap is optional).
2. **Double-click `PortWatch.exe`.** That is the whole install. A console window opens and prints which
   database it opened and the address to use.
3. Your browser opens at **`http://127.0.0.1:5091`**. Sign in with the first-run account
   **`admin` / `admin123`** and change the password under **Account** (the key icon at the bottom of the sidebar).

> If port 5091 is already taken (another app may own it), the launcher quietly moves to the next free
> port and prints which one it used. Press **`Ctrl+C`** in the console to stop — the database is kept.

### Open it on your phone (Share / QR)

The `.exe` binds to the **whole LAN by default** (`0.0.0.0`), so a phone on the same Wi-Fi can reach it
with no extra setup:

1. On the machine running PortWatch, click **Share** in the top bar.
2. A dialog appears with a **QR code** and the exact address. **Scan the code with the phone camera** —
   the phone opens PortWatch directly, no typing.
3. Prefer typing? The address is also printed in the console and shown in the dialog, e.g.
   `http://192.168.1.20:5091`. On **iPhone / iPad / Mac** you can also use `http://portwatch.local:5091`;
   most **Android** browsers cannot resolve a `.local` name, so use the IP or the QR there.

Checklist if the phone cannot connect:

- Both devices on the **same Wi-Fi** (turn off mobile data on an Android that prefers cellular).
- Allow **PortWatch** through **Windows Firewall** for the current network profile (Private *or* Public).
- Student/guest Wi-Fi often uses **client isolation** and blocks device-to-device traffic. That cannot
  be fixed from the host — use a phone **hotspot** instead (turn it on, join it with the laptop, relaunch).
- Use `http://`, **not** `https://`.

> **Heads-up:** with LAN access on, *anyone* on that Wi-Fi can reach the app, and it has no HTTPS. Change
> the default admin password, or demo on a hotspot. To keep it local-only, launch with `set BIND_HOST=127.0.0.1` first.

### Run from source (development)

Requires **Python 3.10+**.

```bat
pip install -r requirements.txt
start.bat
```

`start.bat` is a thin wrapper around `portwatch_exe.py` — the same code path the `.exe` runs — so the
profiles, seeding, port fall-back and browser behaviour are identical.

---

## How it works

| Step | Page | What you do |
|---|---|---|
| 1 | **Discover** | Find devices on this subnet (ARP sweep, TCP probes, plus Nmap when installed). Register and authorize a host in one click. |
| 2 | **Devices** | Anything you want to scan must be registered and hold a live authorization, or the gate rejects it with a code. The same page holds the **denylist** — addresses the gate must never touch. |
| 3 | **Approved ports** | List the ports each device is supposed to expose, with a justification and an optional expiry. Everything else becomes a finding. |
| 4 | **Scans** | Pick the target, a port preset and an engine, then run it. A running scan can be stopped early; results so far are kept. Each scan has its own CSV and print sheet. **Saved scans** re-run a target on an interval while PortWatch is open. |
| 5 | **Findings** | Acknowledge or close what you have dealt with. Each row opens a detail sheet that says what the service is, what it does, why it matters, what to do and its score (e.g. `Risk 8/10 - High`). |

The **Port reference** link lists every service PortWatch can name, and **Guide and glossary** explains
every word on screen.

## Roles

| Role | Can do |
|---|---|
| **Administrator** | Everything, including users, devices, denylist and the audit log |
| **Lab Technician / Security Analyst** | Discover, scan, cancel, triage findings |
| **Viewer** | Read-only; cannot start a scan or send probes |

Create one account per person under **Users** so the audit log records who did what. The last active
Administrator cannot be disabled or demoted.

<table>
  <tr>
    <td align="center" width="50%"><img src="screenshots/users.png" alt="Users and roles"><br><sub><b>Users</b> — roles, and the last-admin guard</sub></td>
    <td align="center" width="50%"><img src="screenshots/audit-log.png" alt="Audit log"><br><sub><b>Audit log</b> — who did what, when</sub></td>
  </tr>
</table>

## One database per network

PortWatch identifies a device by its **IP address**, and an IP only means one machine *inside one
network*. So each network gets its own profile folder automatically:

```
sites\
  pldthomefibrcg3p8-79fa81\   portwatch.db, secret_key, site.json
  lab-9f8e7d\                 ...
  hotspot-4c5d6e\             ...
```

A profile is chosen by the Wi-Fi **SSID** (when there is one) plus the **subnet** and **gateway** — you
never make a folder by hand. The first time it sees a network it creates and seeds the profile; every
time after it reuses it. The same name appears as a chip in the app's top bar, so two databases never
look identical on screen.

**Overrides** (all optional):

| Command | Effect |
|---|---|
| `PortWatch.exe --list-sites` | List the profiles and the network each belongs to |
| `PortWatch.exe --site home` | Use a profile by name |
| `PortWatch.exe --data <folder>` | Use exactly this folder for the database |
| `set PORTWATCH_DATA_DIR=<folder>` | Same as `--data`, for scripts |

## Nmap is optional

PortWatch ships with a **built-in TCP scanner**, so scanning works on a fresh machine. Nmap adds
service/version detection and is what the paper documents.

**Option A — portable, no admin rights.** Unpack `nmap-*-win32.zip` from
<https://nmap.org/dist/> into `tools\` so you end up with `tools\nmap-7.92\nmap.exe`. PortWatch finds it
automatically and uses the newest version it sees.

**Option B — normal installer.** Run `nmap-*-setup.exe` and keep **Npcap** checked with
*"Install Npcap in WinPcap API-compatible Mode"*.

Either way, the dashboard's Scanner tile and the Discover page switch to **"Nmap"**. Scans are sent as
`-sT -sV -Pn`, so a host that ignores ping is still scanned rather than reported as down. `tools\` is
excluded from git on purpose — it is a 60 MB binary, not source.

## Security notes

- A random **`SECRET_KEY`** is generated once per network profile and kept in that profile's `secret_key`
  file. Set the `SECRET_KEY` environment variable to override it.
- Cookies are **`HttpOnly`** and **`SameSite=Lax`**. Set `PORTWATCH_SECURE_COOKIES=1` when serving over HTTPS.
- Every form POST carries a **CSRF token**; weak or expired forms are refused rather than silently accepted.
- Repeated failed sign-ins are **throttled** (5 attempts, 5-minute lockout).
- The **scan gate** is the safety boundary: private ranges only, registered + authorized devices only,
  one `/24` (254 hosts) per run.
- The server binds to **`0.0.0.0`** so phones can reach it. That means anyone on the same Wi-Fi can too.
  Change the admin password, or set `BIND_HOST=127.0.0.1` to keep it local-only.

## Configuration

Everything is optional and set by environment variable before launch:

| Variable | Default | Purpose |
|---|---|---|
| `BIND_HOST` | `0.0.0.0` | Interface to listen on. `127.0.0.1` = local-only |
| `BIND_PORT` | `5091` | Port (auto-advances if busy) |
| `PORTWATCH_DATA_DIR` | auto per network | Force a database folder |
| `PORTWATCH_NO_BROWSER` | _(unset)_ | `1` = do not open the browser |
| `PORTWATCH_ADMIN_PASSWORD` | `admin123` | First-run seed password |
| `SECRET_KEY` | random per profile | Override the persisted session key |
| `PORTWATCH_SECURE_COOKIES` | `0` | `1` when serving over HTTPS |
| `PORTWATCH_SCHEDULER` | `1` | `0` disables saved-scan scheduling |
| `PORTWATCH_NAME` | `portwatch` | The `<name>.local` mDNS address |
| `PORTWATCH_ALERT_SEVERITY` | `high` | `high` / `medium` / `low` / `off` |
| `PORTWATCH_ALERT_TO`, `PORTWATCH_ALERT_FROM`, `PORTWATCH_SMTP_HOST`, `PORTWATCH_SMTP_PORT`, `PORTWATCH_SMTP_USER`, `PORTWATCH_SMTP_PASSWORD` | _(unset)_ | Optional email alerts — a no-op until host + recipient are set |

## Password recovery

There is no email reset — recovery is local, on purpose:

```bat
python reset_admin.py
```

Run it on this machine, in this folder. It asks for a new password and re-enables the account, in the
database for **the network you are currently on** (use `--site` / `--data` / `--list-sites` to pick
another). It needs Python — the `.exe` does not bundle the recovery tool.

## Building the `.exe`

`PortWatch.exe` is built with PyInstaller from `PortWatch.spec`. To rebuild after a code change:

```powershell
powershell -ExecutionPolicy Bypass -File .\build_exe.ps1
```

The script installs PyInstaller if needed, stops a running `PortWatch.exe` so the file is not locked,
refreshes the icon from `PortWatch.png`, builds, and copies the result to this folder. The spec bundles
`app\templates`, `app\static` and `schema.sql` inside the executable; the `sites\` databases and the
portable Nmap stay outside it, next to the `.exe`.

## Tests

```bat
python -m pytest -q
```

The suite covers the scan gate, the parser, conformance, the classifier, the scan service, reports,
auth, routes, the hardening pass (schema, CSRF, login page), the alert threshold/email no-op, the
cancel path, the per-network site profiles, discovery reporting, and the Share / QR dialog.

## Project layout

```
PortWatch.exe            the frozen double-click launcher
portwatch_exe.py         the launcher source (also run by start.bat)
config.py                configuration, paths, secrets
app/                     Flask app: routes, templates, static (css, js, icons)
core/                    scanning, netinfo, sites, scheduler, db, reports
utils/                   shared helpers
tests/                   pytest suite
docs/                    lab deliverables + role guides (not shipped in the repo)
screenshots/             images used by this README
schema.sql, seed.py      database schema and first-run seed
```

## Documentation

- **`README_START.md`** — the long-form operator guide (workflow, firewall, Nmap, alerts, risk table).
- **`docs/PortWatch - Analyst and Viewer Guide.md`** — step-by-step for the two non-admin roles.
- **`docs/PortWatch - Demo Script.md`** — a three-account demo walkthrough with talking points.

---

<p align="center"><sub>Built with Flask, SQLite and Nmap · runs entirely offline · for authorized networks only.</sub></p>
