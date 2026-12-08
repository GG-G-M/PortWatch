# PortWatch — Guide for the Security Analyst and Viewer roles

This guide is for the two non-administrator accounts:

| Account | Password (first run) | Role |
|---|---|---|
| `analyst` | `analyst123` | Lab Technician / Security Analyst |
| `viewer` | `viewer123` | Viewer |

Change the password after the first sign-in (see **Your account**). One account per
person: the audit log records who did what, so a shared login makes that record
worthless.

---

## 1. Signing in

1. Open the address your administrator gave you. On this machine it is
   `http://127.0.0.1:5091`.
2. Type the username and password. The eye icon on the right shows what you typed.
3. **Remember me** keeps you signed in after the browser is closed. Leave it off on a
   shared lab machine.

**Which database am I in?** PortWatch keeps one database per network, so the top bar shows
a chip with the network name (the Wi-Fi name, or the subnet) beside the address chip. If
you move the laptop from the lab to a hotspot and the device list looks different, that is
why: you are in that network's database now. The console window prints the same name and
says whether it opened an existing database or created a new one.

**Your first sign-in with an administrator-issued password does not go to the
dashboard.** You land on *Account — Change password* and every other page redirects
back there until you set a new one. That is deliberate: the administrator knows the
password they gave you, so it is not a secret yet. Sign out still works, so you are
never trapped.

If an administrator resets your password later, the same thing happens: next sign-in
asks for a new one.

### Password rules

- at least 8 characters;
- at least one letter and at least one digit;
- not your username;
- different from the password you are replacing.

### How long a session lasts

Eight hours, then you sign in again. Two changes apply the moment an administrator
saves them — you do not have to wait for a new session:

- **demoted** — you keep the new, smaller role on your very next click;
- **deactivated** — you are signed out with a message on your next click.

---

## 2. What each role can do

| | Security Analyst | Viewer |
|---|---|---|
| Dashboard, trend chart, alert banner | yes | yes |
| Discover — see hosts on the network | yes | yes |
| Discover — actually run a sweep | yes | **no**, shows a read-only notice |
| Devices, approved ports — read | yes | yes |
| Devices, approved ports — change | no | no |
| Run a scan, cancel a scan | yes | no |
| Saved (scheduled) scans | yes | no |
| Findings — read | yes | yes |
| Findings — acknowledge, close | yes | no |
| Findings — approve a port (resolves it) | no | no |
| Port reference, guide and glossary — read | yes | yes |
| Reports — print view | yes | yes |
| Reports — findings CSV | yes | **no**, the card says so |
| Users, risk table, audit log | no (not in the menu) | no (not in the menu) |
| Your own password | yes | yes |

Everything the Viewer cannot do is blocked twice: the button is hidden or replaced by
an explanation, and the server refuses the request even if it is sent by hand. If you
ever see a **403 — Not allowed** page, you found the second layer.

---

## 3. Reading the shared pages

### Dashboard

- **Four stat cards** — devices, authorized devices, open findings, scans. Click one to
  open the list behind it.
- **Open ports per scan** — two lines over the last twelve scans: ports found and new
  findings. Click a dot to open that scan.
- **Risk breakdown** — high / medium / low counts. Click a row to open just those
  findings.
- **Alert banner** appears when at least one open finding is at or above the
  configured severity floor. It is the same rule the optional email uses.
- **The trend is only as good as the scan history.** A fresh install shows an empty
  chart, not a broken one.

### Severity and status

PortWatch reports severity and verdict, never a numeric exposure score for a device.

| Word | Meaning |
|---|---|
| **High / Medium / Low** | How risky the service is, weighted by whether it is approved |
| **Verdict: approved** | The port is on this device's allowlist |
| **Verdict: unapproved** | It is open but nobody approved it — this is what triage is for |
| **Open** | Nobody has looked at it yet |
| **Acknowledged** | Seen and being handled; it stays in the list |
| **Closed** | Done, with an optional note saying what was done |

Under the severity chip on **Findings** and on a scan row there is a small **`8/10`**. That
is the **service** score, not a device score: it comes from the Risk table and it is what
turned into High, Medium or Low. The same number appears beside the service on the
**Port reference** page and in the finding's detail sheet, so the three never disagree. An
administrator who changes a score re-bands the findings that are still open; closed rows
keep the band they were recorded with.

### The detail sheet

Click any row on **Findings**. The sheet carries the machine facts (port, service, reason,
occurrences, first and last seen) and then a block in plain words:

- **What it does** — the standard job of that port, not a guess about this machine.
- **Why it matters** — the actual exposure, in one sentence.
- **What to do** — the usual first move.

A service PortWatch cannot name gets an honest entry instead of an invented one: it says
the port answered but nothing in the list matches it, and it names the port's range
(well-known, registered or dynamic) so a random-looking number makes sense. Those stay
**High** until someone identifies them.

### Port reference

**Port reference** in the sidebar is the same knowledge for every service PortWatch can
name, grouped by category (remote access, file sharing, databases, web, mail, directory,
network, messaging, printing, phones, unidentified) and sorted highest score first inside
each group. The search box narrows it as you type — try `3389`, `telnet` or `password`.
Any signed-in role can read it; it changes nothing.

---

## 4. The Security Analyst's day

The loop is short: **find the host, scan it, read what is open, tidy the findings.**

### 4.1 Discover

1. **Discover** in the sidebar.
2. The range is filled in from this machine's own adapter. Change it only to another
   private range the lab owns.
3. **Run discovery.** ARP, TCP probes and (when installed) Nmap ping — roughly 5 to 15
   seconds for a `/24`.
4. The table lists each host, how it answered, its open ports and whether PortWatch
   already knows it: *Authorized*, *Registered*, or *Unknown*.
5. Below the results is a **Network checklist for this scan**, built from this machine's
   adapter, subnet, gateway and Wi-Fi name. It is the fastest way to explain "I can't see
   the other devices": it flags client/AP isolation, a guest SSID, a phone hotspot, and a
   VPN or virtual adapter that has taken over the route. The same list is on **Guide and
   glossary → "I can't see the other devices"**.

A newly discovered host is **not** scannable yet. Registering and authorizing it is an
administrator action, and the row says so instead of offering you a button that would
be refused.

### 4.2 Run a scan

**Scans → New scan.**

| Field | What it means |
|---|---|
| **Target** | One address (`192.168.1.10`), a comma-separated list, or a subnet (`192.168.1.0/24`). Subnets are capped at one `/24` per run — 254 hosts. |
| **Scope** | *Use the target field* or *All registered devices*. The second ignores the target box. |
| **Ports** | A preset, or **Custom range**. |
| **Custom ports** | Only used with *Custom range*: `22,80,443` or `1-1024`. |
| **Engine** | *Auto* (Nmap when installed, otherwise the built-in scanner), *Built-in TCP scanner*, or *Nmap*. |

Port presets:

| Preset | What it covers |
|---|---|
| Quick | 30 service ports — the everyday choice |
| Web only | 80, 443, 8080 and friends |
| Common | Top 1024 plus extras |
| Nmap top 1000 | Needs Nmap installed |
| Full | All 65535 ports — slow, use it on one host only |

**Before the scan starts, PortWatch checks the authorization gate.** Two outcomes:

- **Nothing passes** — you get a red message naming the reason codes and *no scan is
  created*. Nothing was probed.
- **Some pass** — you get a warning saying how many will be skipped, and the rest is
  scanned normally.

### 4.3 Gate reason codes

These appear when a target is refused. They are not errors; they are the tool telling
you what is missing.

| Code | Name | What to do |
|---|---|---|
| 1 | MISSING_AUTHORIZATION | The device is registered but has no live authorization. Ask an administrator to authorize it. |
| 2 | NOT_REGISTERED | The address is not a device yet. Register it first. |
| 3 | OUT_OF_SCOPE_RANGE | Outside the ranges this install is allowed to touch. |
| 4 | NON_PRIVATE_RANGE | A public address. PortWatch only scans private lab networks. |
| 5 | INVALID_IP | Not an address. Check for a typo or a stray comma. |
| 6 | DISALLOWED_PROTOCOL | That protocol is not permitted by the gate. |
| 7 | EMPTY_TARGET | Nothing was sent. |
| 8 | EXPIRED_AUTHORIZATION | The authorization ran out. Ask for a renewal. |
| 9 | DENYLISTED | Deliberately excluded — for example a router or a medical device. Never scan it, and do not ask for an exception without a written reason. |

### 4.4 While it runs, and stopping it

The scan page shows a live bar: phase, host, and how many targets are done. It polls
itself, so leave the tab open.

**Cancel** stops the run at that moment — including partway through a single host.
Ports already found are **kept** and stored, and the page says *"You cancelled this
scan"*, in blue, not red. A cancelled scan is a deliberate act, not a failure; the
results are real, they are just not the whole picture.

### 4.5 Reading a scan

The scan page has one card per host:

- every open port with its service, the severity, and whether it is on the allowlist —
  plus the small service score under the chip, and the service name is a tooltip that
  says what the service does;
- a summary of ports found and findings raised;
- **CSV** — every open port in this run, for a spreadsheet;
- **Print** — a clean sheet with the summary, for the appendix or a PDF.

Two things to know:

- **Only open ports appear.** No row means nothing answered on the ports you chose —
  try a wider preset before deciding the host is clean.
- **A port is a finding when it is not on this device's allowlist.** An approved port
  that is a high-risk service is still flagged; an approved port whose version string
  changed is flagged too.

### 4.6 Saved scans

On the Scans page, **Saved scans** re-runs a target on an interval — 15 minutes up to
once a day. Each run uses the same gate and the same rules as a manual scan, and each
produces its own scan record.

- **Pause** stops future runs without deleting the schedule.
- **Delete** removes it.
- Runs happen **while PortWatch is open**. A closed app does not run schedules.

Use it for a device you must watch, not for a whole subnet: every run writes findings,
and a noisy schedule buries the interesting ones.

### 4.7 Triage

**Findings** is the work queue. It is sorted by severity, then by anything still open,
then by most recently seen.

Before you decide anything, click the row. The detail sheet says what the service is, what
it does, why it matters and what to do, with its score and band — enough to write a
sensible note without leaving the page. **Port reference** in the footer of the sheet opens
the full list if you want to compare it with something else.

For each row:

| Action | Result |
|---|---|
| **Acknowledge** | Marks it seen. It stays in the list so it cannot be forgotten. |
| **Close** | Marks it done, with an optional note. Put the reason in it — "approved by the lab supervisor, ticket 214" is worth more than a bare close. |

What an analyst **cannot** do is *approve* the port, which is the clean way to resolve
a finding. That is an administrator action, because it changes what the device is
allowed to expose. When a finding deserves approval, close it with a note saying who
approved it and ask an administrator to add it under **Approved ports** — the finding
closes itself with a note naming the approval when they do it from the findings row.

### 4.8 Reports

- **Findings CSV** — one row per finding, for a spreadsheet or the paper appendix.
- **Print report** — devices plus findings, print-ready. Use the browser's *Print →
  Save as PDF*.
- **Per-scan CSV and print** are opened from each scan's own page, not here.

Every export carries severity and verdict only. There is no numeric exposure score for a
device anywhere in this tool, on purpose — the only number on screen is the score of one
service, and the Port reference explains where it came from.

---

## 5. The Viewer's job

The Viewer is the read-only seat: a panel member, a supervisor, or someone reviewing
the lab without touching it.

What you can do:

1. **Dashboard** — the four cards, the two-line trend, the risk breakdown and the alert
   banner. Every card and dot is a link; clicking is safe.
2. **Discover** — open the page to see the range that would be swept. The run button is
   replaced by a read-only notice, and the server refuses a hand-made request too.
3. **Devices and Approved ports** — read both lists. No add, edit, delete, authorize,
   revoke or deny-list controls are shown.
4. **Scans** — open any run, read the per-host results, and print it.
5. **Findings** — read the queue and open a finding's detail. The acknowledge and close
   buttons are absent, with a line explaining why.
6. **Reports** — the print view works, which is the best way to get a screenshot or a
   PDF for a report. The findings CSV is refused, and the card says so rather than
   offering a button that fails.
7. **Your own password** — change it like anyone else.

If you need something changed, note the device address (or scan number) and the exact
port, and hand it to an analyst or an administrator. That is faster than describing the
screen.

---

## 6. Your account

The key icon at the bottom of the sidebar opens **Account — Change password**.

- Enter the current password, the new one twice.
- The same password as before is refused, as is one that contains no digit or is your
  username.
- A forced change (first sign-in or after an administrator reset) is the same page; you
  simply cannot leave it until the password is set.

---

## 7. Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| Every page bounces to *Change password* | A password change is required (first sign-in or an admin reset) | Set the new password; sign out is still available |
| **403 — Not allowed** | The button you used is not part of your role | Nothing is broken. Ask an administrator, or use the read-only path |
| "Nothing to scan: every target was refused by the authorization gate" | No target passed — usually an unregistered or unauthorized address | Read the code in the message and use the table in 4.3 |
| "N of M target(s) will be skipped by the gate" | A mixed list, e.g. one good address and one public one | The scan runs on the allowed part; fix the other address separately |
| No open ports on a host you know is running a service | The service is on a port outside the preset, or a firewall drops the probe | Try Common, or a custom range that includes the port. The scan page tells you whether the host answered at all — *alive but no open ports* means widen the preset, *never answered* means reachability |
| Discover finds only this PC and the router | Client/AP isolation, a guest SSID, a phone hotspot, or a VPN/virtual adapter holding the route | Read the **Network checklist** on the Discover page, and Guide → "I can't see the other devices". PortWatch cannot change the router; that is a router setting |
| The device list and scans look empty on a new network | You moved network, so PortWatch opened that network's database | This is the one-database-per-network design. Point at the top-bar chip; use `--list-sites` to see the profiles |
| A scan sits at *running* for a long time | A big range or the Full preset | Cancel it; results so far are kept. Then narrow the target |
| A scan is marked **failed** with a red banner | The gate refused everything, or the host could not be reached | The banner names the reason codes; see 4.3 |
| A scan is marked **failed** but says *"You cancelled this scan"* | You stopped it — this is normal | Nothing to fix; start a new scan when ready |
| "Too many failed attempts" on sign-in | Five wrong passwords from this machine for this account | Wait for the countdown shown on the page, then try again. Your account is not locked for other machines |
| The page looks unstyled or buttons do nothing | The tab is stale after an update | Hard-reload with Ctrl+F5 |
| You are signed out unexpectedly | The 8-hour session ended, or an administrator deactivated the account | Sign in again; if it repeats, ask whether the account is still active |

---

## 8. Words this guide uses

The in-app **Guide and glossary** has a definition for every term on screen — device,
authorization, gate, allowlist, finding, severity, verdict, triage, preset, engine,
subnet. When a page uses a word you are unsure of, that page is the authority, not this
document.

---

*PortWatch — Open Port Assessment Tool. This guide covers the `analyst` and `viewer`
roles only. Administrator tasks (devices, authorizations, approved ports, the deny
list, users, the risk table and the audit log) are covered in the administrator guide.*