# PortWatch — Demonstration Script

How to run PortWatch from the `.exe`, what to show with each of the three accounts,
and what to say while you show it. Budget **8–10 minutes** for the full run, or use the
**60-second version** at the end if time is short.

Companion documents:

- **`README_START.md`** — install, ports, Nmap, alerts, password recovery.
- **`PortWatch - Analyst and Viewer Guide.md`** — the deep, click-by-click reference for
  the two non-administrator accounts.
- **`PortWatch - Security Functions and Network Layout.docx`** — the written deliverable.

---

## 0. Before you start (2 minutes)

1. **Double-click `PortWatch.exe`** in this folder (`C:\Users\gilgr\Desktop\PortWatch`).
   Keep `PortWatch.exe` and the `tools\` folder together — the app finds the portable Nmap
   in `tools\` and keeps its databases in `sites\` beside the `.exe`.

2. A black console window opens and prints which database it opened for this network —
   for example:

   ```
   ============================================
               PortWatch Launcher
   ============================================

   [PortWatch] Database: PLDTHOMEFIBRCg3p8
   [PortWatch] Network:  192.168.1.0/24  via Wi-Fi  gateway 192.168.1.1  SSID "PLDTHOMEFIBRCg3p8"
   [PortWatch] This network already has a database - using it (last used ...).
   [PortWatch] Folder:   C:\Users\gilgr\Desktop\PortWatch\sites\pldthomefibrcg3p8-79fa81

   [PortWatch] Local access:   http://127.0.0.1:5091
   [PortWatch] LAN access is off. Set BIND_HOST=0.0.0.0 to allow it.
   [PortWatch] Press Ctrl+C to stop
   ```

   On a network it has not seen before it says **NEW network - no database existed for it,
   so one was created.** That is the sentence to point at: PortWatch keeps **one database
   per network**, because a device is identified by an IP address and the same
   `192.168.1.x` at home and in the lab are different machines. The same network name
   shows as a chip in the app's top bar, so you can always tell which database you are in.

   Your browser opens on that address by itself. If it does not, copy the
   **Local access** link into the browser.

3. **If the console says `Port 5091 is busy; using 5092 instead`**, use the address it
   printed. That means something else on the PC already owns 5091 (on this machine the
   Lasaya app does when it is running). The launcher moves up a port on its own —
   nothing is broken.

4. The accounts you will use:

   | Account | Password | Role | Use it to show |
   |---|---|---|---|
   | `admin` | `admin123` | Administrator | Setup, users, audit, risk table, registering devices |
   | `analyst` | `analyst123` | Lab Technician / Security Analyst | The daily scanning and triage loop |
   | `viewer` | `viewer123` | Viewer | Read-only access and least privilege |

   > **Change `admin123` before any real use.** Account icon (key) → change password.
   > For a shared machine, set `PORTWATCH_ADMIN_PASSWORD` before the first run instead.

5. **Nmap is optional.** The Scanner tile says **Nmap** when `tools\nmap-7.92\nmap.exe` is
   found, otherwise **Built-in**. Both engines scan; Nmap adds service and version
   detection. If a demo machine has no Nmap, everything still works — just say so.

6. **Stopping:** press `Ctrl+C` in the console window, or close it. The database is kept.

---

## 1. The cast — why three accounts

Say this up front; it frames the whole demo:

> PortWatch has three roles because one account with all the power breaks accountability.
> The **administrator** sets the rules — which devices may be scanned and which ports are
> allowed. The **analyst** does the day-to-day work — discovers, scans, triages findings.
> The **viewer** can see everything but change nothing, which is what you give a manager
> or an auditor. Every action is written to the audit log with the account that did it.

---

## 2. Opening — sign in as `admin` (30 seconds)

1. Sign in with `admin` / `admin123`.
2. Land on the **Dashboard**. Walk the four tiles left to right:
   - **Devices** — how many hosts are registered.
   - **Open findings** — problems still open.
   - **Scans run** — total scans on this instance.
   - **Scanner** — *Nmap* or *Built-in*.
3. Point at the **header chip** (top right): the network this PC is on and its gateway.
4. Scroll to **Risk breakdown**, **Recent scans** and **This host** — one line each.

> The dashboard answers "is anything wrong right now?" before you click anything.

---

## 3. The setup story — still `admin` (1–2 minutes)

The point of this section is the **gate**: PortWatch refuses to scan anything it was not
told about. Show the rule, not just the screens.

1. **Devices** — every row is a host that is *registered* **and** holds a live
   *authorization*. Explain: registered alone is not enough; the authorization is the
   permission to touch it, and it can be revoked. Show the **denylist** on the same page:
   an address here is never touched, even if someone registers it.
2. **Approved ports** — the allowlist is the *expected* posture for each device. Anything
   open that is not on this list becomes a **finding**. This is the whole idea: not "what
   is open", but "what is open that should not be".
3. **Users** — the three roles. Mention the last active administrator cannot be demoted,
   and an admin-created account is forced to set its own password on first sign-in.
4. **Risk table** — every service a scan can name already carries a score from one stated
   rubric, and each row says what the service does. An administrator can change a score
   here; open findings are re-banded and the next scan uses it, with no code edit or
   restart. Point at **Port reference** too: it is the same knowledge, readable by every
   role.
5. **Audit log** — every sign-in, scan, gate rejection and change is recorded with the
   account that did it.

> If you only have a minute, show **Devices** (registered + authorized + denylist) and
> **Approved ports**. Those two screens are the safety model.

---

## 4. The analyst's loop — sign in as `analyst` (3–4 minutes)

Sign out (bottom-right icon) and sign in as `analyst` / `analyst123`.

**Say first:** the **Administration** section is gone from the sidebar. That is not a bug —
the analyst cannot manage users, the risk table or the audit log. A direct visit to those
URLs returns a "Not allowed" page, not a hidden button.

### 4.1 Discover

1. Open **Discover** and run a discovery on this machine's subnet.
2. Show the result list and the **methods** column — ARP, TCP, Nmap.
3. The talking point: phones ignore ping, so a ping sweep finds almost nothing. ARP
   happens below IP, so every device physically on the segment answers it. That is why
   the list is real.
4. If only this PC and the router appear, read the warning aloud: it is client/AP
   isolation on the router, not a scanner bug. PortWatch says so instead of guessing.
   Scroll to **Network checklist for this scan** — it is built from *this* machine's
   adapter, subnet, gateway and Wi-Fi name, and it also warns when the active adapter is a
   VPN or virtual switch (the scan would be running on a virtual network with no real
   devices). The same steps are on **Guide and glossary → "I can't see the other
   devices"**.
5. Note the analyst can scan hosts that are **already authorized**; **registering** a new
   host is an administrator action (the button only appears for an admin).

### 4.2 Run a scan

1. Open **Scans**, choose the target `127.0.0.1`, a port preset, engine **Auto**, and run.
2. While it runs, show the live progress. Press **Cancel** once to prove it stops within a
   couple of seconds and keeps the results found so far. (You can also just let it finish.)
3. Open the finished scan. Read the summary: engine used, ports found, findings raised,
   duration. If nothing was found, the page tells you which of the two cases it is: hosts
   that **never answered** (unreachable - a network/isolation problem, with the checklist
   linked) versus hosts that are **alive but exposed no open ports** (a closed-port
   result, so widen the preset). That is the "I can't see other devices" question answered
   on the page instead of by guesswork.

### 4.3 Findings and triage

1. Open **Findings**. Each finding has a **severity** (High / Medium / Low), a
   **verdict**, and the service name under the port. There is no exposure score for a
   *device*; the small number under the chip is the score of that one **service**, read
   live from the Risk table.
2. Click a row. The detail sheet says what the service actually is — **what it does, why
   it matters, what to do** — and links to **Port reference**, the page that lists every
   service PortWatch can name. Say the line that matters: the operator never has to take
   a severity on trust.
3. Acknowledge one, then close another. Explain the difference: acknowledged = seen,
   close = dealt with (or accepted).
4. Open one finding's reason line: it says *why* — "open but not on this device's
   allowlist", "new listener since scan #N", or "approved but high-risk service".

### 4.4 Reports

1. Open **Reports**. Show the findings CSV and the print sheet.
2. Point out the analyst can export findings (200), but the **viewer cannot** — you will
   prove that in the next section.

### 4.5 Saved scans (optional, 20 seconds)

On **Scans**, a saved scan re-runs a target on an interval while PortWatch is open. Mention
it as the "keep watching this host" tool; do not wait for it during the demo.

---

## 5. The viewer — sign in as `viewer` (1 minute)

Sign out and sign in as `viewer` / `viewer123`.

1. The **Dashboard**, **Discover**, **Devices**, **Approved ports**, **Scans**, **Findings**,
   **Reports** and **Port reference** pages all open — the viewer can read everything. The
   Port reference is a reading aid, not an administration page: it stays readable so a
   panel member can check a finding's wording themselves.
2. On **Discover**, the scan form is replaced by a notice: this account **cannot send live
   probes**. On **Scans**, a "Read-only role" banner explains the same thing.
3. **The proof of least privilege** — open these directly in the address bar:
   - `http://127.0.0.1:5091/users` → **Not allowed** page.
   - `http://127.0.0.1:5091/audit` → **Not allowed** page.
   - `http://127.0.0.1:5091/risk` → **Not allowed** page.
   - `http://127.0.0.1:5091/reports/findings.csv` → refused (the viewer cannot export).
   These are refused by the server, not just hidden in the menu.

> Why show this? Because "read-only" that is only enforced by a hidden button is not
> read-only. PortWatch checks the role on every request.

---

## 6. The safety story — 1 minute, any account

Wrap up with the guardrails, since a scanner is a dangerous tool if it is careless:

- **The gate** is the safety boundary: private address ranges only, registered **and**
  authorized devices only, a denylist that always wins, and one `/24` (254 hosts) per run
  so a typo like `10.0.0.0/8` cannot become a 16-million-address scan.
- **Cancel** stops the running scan (and terminates Nmap) within a couple of seconds.
- **Security:** passwords are salted and hashed, every form POST carries a CSRF token,
  repeated failed logins are throttled (5 tries, then a 5-minute lockout), and the app
  sends a strict Content-Security-Policy.
- **The audit log** records who did what, including every gate rejection.

---

## 7. Resetting between practice runs

- The data lives under **`sites\<network>-<id>\portwatch.db`**. Closing the app never
  deletes it. `PortWatch.exe --list-sites` prints every profile and which network it
  belongs to.
- To rehearse the **first-run** experience again *without* touching your real data:
  1. Copy the whole `PortWatch` folder somewhere else.
  2. In the **copy**, delete its `sites\` folder.
  3. Double-click the copy's `PortWatch.exe` — it seeds a fresh database and prints the
     `admin` login again.
- **Never delete the real `sites\` folder** unless you mean to lose the scans and findings
  in it. Each profile is a whole environment: users, devices, allowlists, scans, findings.
- Lost the admin password? Run `python reset_admin.py` in this folder on this machine. It
  asks for a new password and re-enables the account, on the database for the network you
  are currently on (`--list-sites` to see the others). (This needs Python; the `.exe` does
  not bundle the recovery tool.)

---

## 8. If something goes wrong

| Symptom | Fix |
|---|---|
| Console says a different port | That port is in use; use the **Local access** link it printed. |
| Browser did not open | Copy the **Local access** link into the browser. |
| `Scanner` tile says **Built-in** | Nmap was not found. Fine for the demo; to add it, unpack the Nmap zip into `tools\` so you have `tools\nmap-7.92\nmap.exe`, then restart. |
| "Too many attempts" on sign-in | The login throttle is active — wait 5 minutes, or sign in as a different account. |
| "Session expired" on a form | The page was open too long or came from another tab. Reload and resubmit. |
| Windows blocks the `.exe` ("Application Control policy" / antivirus) | A freshly built unsigned binary can be held while it is first scanned. Wait a few seconds and run it again, or copy `PortWatch.exe` to a normal folder (Documents) and run it there. |
| Another device cannot reach it | Start with LAN on: in the console run `set BIND_HOST=0.0.0.0` then launch again; allow it through Windows Firewall on **Private**; open `http://<this-pc-ip>:<port>`. If that still fails, the router is isolating clients — the Discover page says so. |
| Discover finds only this PC and the router | Router client/AP isolation, or a phone hotspot (clients cannot see each other by design). Read the **Network checklist** on the Discover page and the "I can't see the other devices" guide. |
| Console says a different database (SSID) | You changed network, so PortWatch opened that network's database. That is correct — one database per network. Use `--site` / `--list-sites` to pick another. |

---

## 9. The 60-second version

1. Double-click **`PortWatch.exe`**; sign in as `admin`.
2. Dashboard — four tiles, one sentence each.
3. **Devices** — "registered *and* authorized, or the gate refuses it", plus the denylist.
4. **Approved ports** — "anything open that is not here is a finding".
5. Sign in as `analyst` — note the Administration menu is gone.
6. **Discover** — "ARP finds the phones ping cannot".
7. **Scans** — run `127.0.0.1`, press **Cancel**, "stops in two seconds and keeps results".
8. **Findings** — one severity, one verdict, one reason line; open a row and read what the
   service does; acknowledge one.
9. Sign in as `viewer` — open `/users` in the address bar → "Not allowed".
10. Close: "least privilege, an audit trail, and a gate that will not scan what it was not
    told about."

---

## 10. Questions you are likely to get

**"How is this different from just running Nmap?"**
Nmap tells you what is open. PortWatch tells you what is open *that should not be*, against
a per-device allowlist, with a gate that refuses anything you did not authorize, and an
audit trail of who scanned what.

**"Is it safe to run on a real network?"**
It is built to be. Private ranges only, one `/24` at a time, registered and authorized
devices only, a denylist that always wins, and a cancel that stops Nmap immediately. It is
still a scanner — run it only on networks you are responsible for.

**"What stops a typo from scanning the whole company?"**
Target expansion is capped at 254 hosts (`HOST_LIMIT`), and the gate checks every address
before the engine sees it.

**"Where is the data?"**
SQLite in a per-network folder, `sites\<network>-<id>\portwatch.db`, next to the `.exe`.
Nothing leaves the machine unless you configure the optional alert email.

**"Can several people use it at once?"**
Yes. Each person gets their own account so the audit log names them; sessions are separate
and survive a restart. The last active administrator cannot be disabled or demoted.

**"Why did the viewer get a 403 instead of a hidden button?"**
Because hiding a button is not access control. The server checks the role on every request.

**"Why is the severity High/Medium/Low instead of a number?"**
A number invites false precision. Severity is a judgement with a written reason; the risk
table lets an administrator tune a service's weight (0–10) when the default is wrong for
their environment.