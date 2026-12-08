# Running PortWatch

## Just run it (the normal way)

Double-click **`PortWatch.exe`** in this folder. That is the whole install.

It picks the database for the network you are on, seeds it on the first visit, starts the
server, prints which database it opened and the local (and, if enabled, LAN) address, and
opens your browser. Keep `PortWatch.exe` and the `tools\` folder together: the app looks
for the portable Nmap in `tools\`, and it keeps its databases in `sites\` beside the
`.exe`.

- Local: `http://127.0.0.1:5091`
- If port 5091 is already in use (on this machine the Lasaya app owns it when it is
  running), the launcher moves to the next free port and prints which one it used.
- Press `Ctrl+C` in the console window to stop it. The database is kept.

Sign in with the first-run account (`admin` / `admin123`) and change the password under
**Account** (the key icon at the bottom of the sidebar).

The schema is applied automatically on every start, so an older database gains new tables
and columns without being deleted.

The server binds to **localhost only** by default. To let another device on the same
network use it, set the bind address before launching - see "Other devices on the
network" below.

The demonstration walkthrough - what to show with `admin`, `analyst` and `viewer`, and
what to say - is in **`docs\PortWatch - Demo Script.md`**.

## One database per network

PortWatch identifies a device by its **IP address**, and an IP only means one machine
*inside one network*. Home and the lab are both usually `192.168.1.x`, so a single
database carried between them would merge two different machines and mix their
allowlists, findings and history.

So each network gets its own profile folder automatically:

```
sites\
  pldthomefibrcg3p8-79fa81\   portwatch.db, secret_key, site.json
  lab-9f8e7d\                 ...
  hotspot-4c5d6e\             ...
```

A profile is chosen by the Wi-Fi **SSID** (when there is one) plus the **subnet** and
**gateway**. The first time it sees a network it creates the profile and seeds it; every
time after it reuses it. You never make a folder by hand.

At startup the console says which one it opened, and whether it is new:

```
[PortWatch] Database: PLDTHOMEFIBRCg3p8
[PortWatch] Network:  192.168.1.0/24  via Wi-Fi  gateway 192.168.1.1  SSID "PLDTHOMEFIBRCg3p8"
[PortWatch] First time on this network - no database existed for it, so one was created.
```

or, on the next visit:

```
[PortWatch] This network already has a database - using it (last used 2026-12-01 22:14:10).
```

The same network name appears as a chip in the app's top bar, so two databases never look
identical on screen.

**Migrating an old single-database install.** The first profile ever created adopts the
old `instance\portwatch.db` (and its `secret_key`) by copying them in, so your existing
scans, findings and accounts carry over. The copy is one-way and only for the first
profile - later networks start clean.

**Overrides** (all optional):

| Command | Effect |
|---|---|
| `PortWatch.exe --list-sites` | List the profiles and the network each belongs to |
| `PortWatch.exe --site home` | Use a profile by name (folder or display name) |
| `PortWatch.exe --data <folder>` | Use exactly this folder for the database |
| `set PORTWATCH_DATA_DIR=<folder>` | Same as `--data`, for scripts |

## Running from Python (development)

1. Install Python 3.10+.
2. Install dependencies once:

   ```bat
   pip install -r requirements.txt
   ```

3. Double-click **`start.bat`** (or run the waitress command yourself).

The `start.bat` path does exactly what `PortWatch.exe` does (same site profiles, seeding,
port fall-back and browser), but needs Python installed.

## The normal workflow

1. **Discover** - finds devices on this subnet (ARP sweep, TCP probes, plus Nmap when
   installed). Register and authorize a host in one click.
2. **Devices** - anything you want to scan must be registered and hold a live
   authorization, otherwise the gate rejects it with a code. Asset tag and owner are
   optional. The same page holds the **denylist**: addresses the gate must never touch,
   even if they are registered.
3. **Approved ports** - add the ports each device is supposed to expose, with a
   justification and an optional expiry. Everything else becomes a finding.
4. **Scans** - pick the target, a port preset and an engine, then run it. A running scan
   can be stopped early; results collected so far are kept. Each scan has its own CSV
   and print sheet on the scan page. **Saved scans** re-run a target on an interval
   while PortWatch is open.
5. **Findings** - acknowledge or close what you have dealt with. Severity is High,
   Medium or Low with a reason. Open a row and the detail sheet also says what the
   service is, what it does, why it matters and what to do about it, with its score
   (for example `Risk 8/10 - High`). There is no numeric exposure score for a device.

The **Port reference** link in the sidebar lists every service PortWatch can name -
port, what it does, why it matters, what to do and its score - and the search box
narrows it as you type. The **Guide and glossary** link explains every word on screen
(device, authorization, gate, allowlist, finding, severity, verdict, triage, preset,
engine).

## Roles

| Role | Can do |
|---|---|
| Administrator | Everything, including users, devices, denylist and the audit log |
| Lab Technician / Security Analyst | Discover, scan, cancel, triage findings |
| Viewer | Read-only; cannot start a scan or send probes |

Create one account per person under **Users** so the audit log records who did what. The
last active Administrator cannot be disabled or demoted.

Step-by-step instructions for the two non-administrator roles are in
**`docs\PortWatch - Analyst and Viewer Guide.md`**: sign-in, what each role can and
cannot do, the analyst's daily loop, gate reason codes, and a troubleshooting table.

A ready-to-present walkthrough - three accounts, talking points, and a 60-second version -
is in **`docs\PortWatch - Demo Script.md`**.

## Security notes

- A random `SECRET_KEY` is generated once per network profile and kept in that profile's
  `secret_key` file. Set the `SECRET_KEY` environment variable to override it.
- Cookies are `HttpOnly` and `SameSite=Lax`. Set `PORTWATCH_SECURE_COOKIES=1` when serving
  over HTTPS.
- Every form POST carries a CSRF token. Weak or expired forms are refused with a
  "Session expired" page rather than being silently accepted.
- Repeated failed logins are throttled (5 attempts, 5-minute lockout).
- The scan gate is the safety boundary: private ranges only, registered + authorized
  devices only, one /24 (254 hosts) per run.

## Nmap is optional

PortWatch ships with a built-in TCP scanner, so scanning works on a fresh machine.
Nmap adds service and version detection and is what the paper documents.

**Option A - portable, no administrator rights.** Unpack the Nmap zip
(`nmap-*-win32.zip` from <https://nmap.org/dist/>) into `tools\` so you end up with
`tools\nmap-7.92\nmap.exe`. Restart PortWatch; it finds the folder automatically and
uses the newest version it sees. This is what is set up on this machine.

**Option B - normal installer.** Run `nmap-*-setup.exe` and keep **Npcap** checked with
"Install Npcap in WinPcap API-compatible Mode". Npcap is already installed here
(`C:\Windows\System32\Npcap\wpcap.dll`, service `npcap`), so option A can use raw
sockets too.

Either way, the dashboard's Scanner tile and the Discover page switch to "Nmap". Scans
are sent as `-sT -sV -Pn`, so a host that ignores ping is still scanned rather than
reported as down.

`tools\` is excluded from git on purpose - it is a 60 MB binary, not source.

## Other devices on the network

The server binds to `127.0.0.1` by default. To expose it to the LAN, open a terminal in
this folder and launch with the bind address set:

```bat
set BIND_HOST=0.0.0.0
PortWatch.exe
```

`PortWatch.exe` prints the `http://<this-pc-ip>:<port>` address to use from the other
device.

Then:

1. Keep both devices on the same Wi-Fi/network.
2. Allow Python through Windows Firewall on **Private** networks when prompted.
3. Open `http://<this-pc-ip>:5091` on the other device.

If other devices time out, the router is usually isolating clients (AP/client
isolation, guest SSID, or separate SSID per band). PortWatch's Discover page reports
this case explicitly when only the router answers, and builds a **network checklist** from
your actual adapter, subnet, gateway and Wi-Fi name. It also warns when the active adapter
is a VPN or virtual switch, because then the scan runs on a virtual network with no real
devices on it. PortWatch cannot change the router setting; that is a manual step on the
router's admin page.

## Password recovery

There is no email reset. Recovery is local, by design:

```bat
python reset_admin.py
```

Run it on this machine, in this folder. It asks for a new password and re-enables the
account. Because there is one database per network, it resets the account in the database
for **the network you are currently on**; use `--site <name>` or `--data <folder>` to pick
another, and `--list-sites` to see what is available. This needs Python installed - the
`.exe` does not bundle the recovery tool, on purpose: a password reset should be a
deliberate local action.

## Building the .exe

`PortWatch.exe` is built with PyInstaller from `PortWatch.spec`. PyInstaller is a
build-time tool only; it is not needed to run the app. To rebuild after a code change:

```powershell
powershell -ExecutionPolicy Bypass -File .\build_exe.ps1
```

The script installs PyInstaller if needed, stops a running `PortWatch.exe` so the file is
not locked, refreshes the icon from `PortWatch.png`, builds, and copies the result to this
folder. The spec bundles `app\templates`, `app\static` and `schema.sql` inside the
executable; the `sites\` databases and the portable Nmap stay outside it, next to the
`.exe`.

## Logo and icon

One mark is used everywhere - the ring-of-ports logo - and all three places draw from the
same file:

| Where | File | Set by |
|---|---|---|
| `PortWatch.exe` | `PortWatch.ico` | `icon=` in `PortWatch.spec` |
| Website tab and sidebar | `app\static\img\portwatch.png` | `base.html`, `login.html` |
| This folder | `PortWatch.png`, `PortWatch.ico`, `desktop.ini` | Explorer reads `desktop.ini` |

`PortWatch.png` (1024x1024) is the master. To change the logo, replace it and run:

```bat
python build_icon.py
```

That regenerates `PortWatch.ico` and the web PNG from the master (it needs Pillow, a
build-time tool). `build_exe.ps1` runs the same step automatically, so the `.exe` icon and
the website logo can never drift apart.

## Tests

```bat
python -m pytest -q
```

97 tests cover the gate, parser, conformance, classifier, scan service, reports, auth,
routes, the 2026-11-24 hardening (schema, CSRF, login page), the last four features
(risk-table overrides, alert threshold and email no-op, the host-detail sparkline, and the
forced password-change redirect), the cancel path, the per-network site profiles, and the
discovery checklist / unreachable-host reporting.

## Alerts

One setting drives both the dashboard banner and the optional email:

```bat
set PORTWATCH_ALERT_SEVERITY=high      REM high (default) | medium | low | off
set PORTWATCH_SMTP_HOST=smtp.example.com
set PORTWATCH_SMTP_PORT=587
set PORTWATCH_SMTP_USER=you@example.com
set PORTWATCH_SMTP_PASSWORD=secret
set PORTWATCH_ALERT_TO=admin@example.com
set PORTWATCH_ALERT_FROM=portwatch@example.com
```

The banner always works with no setup. Email is a no-op until a host and a recipient are
set, so a lab machine with no mail relay simply stays quiet instead of erroring.

## Service risk table

Administrators can change a service's severity score (0-10) under **Risk table** in the
sidebar. Each row shows what the service is and what to do about it, so a score is never
set blind. Overrides are stored in the database; a change re-bands the findings that are
still open and is used by the next scan - no code edit or restart. Closed findings keep
the band they were recorded with, and a finding flagged by a version change keeps its
medium band.

Every service a scan can produce is scored, using one stated rubric (full remote control
9-10; data stores and file shares 7-8; account, directory and routing services 5-6;
plain-text or informational 3-4; time sync and discovery 1-2). Only a port whose service
cannot be identified falls back to 9, and the **Port reference** page says so in words.

## Stopping

Close the terminal window, or press `Ctrl+C` in it. The database stays in the profile folder
for the network you were on, under `sites\`.