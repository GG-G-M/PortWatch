# PortWatch service knowledge base - plain-language port reference.
"""What each service PortWatch can see actually does, and why it matters.

This module holds descriptions only. It never stores a risk number: the score
and the severity band are read from ``core.classifier`` at the moment the page
is rendered, so an Administrator's override on the Risk table page shows up
here for free and no number is ever written down twice.

The wording is documentation, not a scoring model. It is deliberately plain so
a non-specialist can read a finding and understand it, and every entry describes
the standard role of the port rather than guessing at the machine in front of
us. Ports whose service cannot be identified fall back to an honest "unidentified"
entry, and the port's range (well-known / registered / dynamic) is named so the
reader knows why the number looks random.
"""
from typing import Any, Dict, List, Optional

from core.portscan import SERVICES

# Alternate names for the same service. Nmap, the Windows service table and the
# allowlist all spell these differently, so one entry serves them all.
ALIASES = {
    "rdp": "ms-wbt-server",
    "vncs": "vnc",
    "smb": "microsoft-ds",
    "telnetd": "telnet",
}

# Order the reference page uses. Anything unknown lands in "Unidentified".
CATEGORY_ORDER = [
    "Remote access and management",
    "File sharing and transfer",
    "Databases and data stores",
    "Web and app servers",
    "Mail",
    "Directory, identity and RPC",
    "Network infrastructure and VPN",
    "Messaging and brokers",
    "Printing, discovery and management",
    "Phones and mobile",
    "Unidentified",
]

SERVICE_INFO: Dict[str, Dict[str, str]] = {
    # ------------------------------------------------------------------
    # Remote access and management
    # ------------------------------------------------------------------
    "ssh": {
        "name": "SSH (Secure Shell)",
        "category": "Remote access and management",
        "what": "Encrypted remote login and file copy - the everyday way to run commands on another machine.",
        "why": "It is a login door. Strong keys are fine; weak or reused passwords get guessed, and an out-of-date server carries known holes.",
        "action": "Approve only where remote administration is genuinely needed, and keep keys or strong passwords in use.",
    },
    "telnet": {
        "name": "Telnet",
        "category": "Remote access and management",
        "what": "Remote login in plain text, with no encryption at all.",
        "why": "Everything typed - including the password - travels in clear text, so anyone on the network can read it. It survives only for old equipment.",
        "action": "Replace it with SSH. If it must stay, allow it only on an isolated segment.",
    },
    "ms-wbt-server": {
        "name": "Remote Desktop (RDP)",
        "category": "Remote access and management",
        "what": "Gives someone a full graphical login to the desktop of the machine.",
        "why": "It is a complete remote login. Stolen or reused credentials are the usual way in, and exposed RDP is among the most attacked ports on the internet.",
        "action": "Keep it inside the LAN, or approve it with a justification and an expiry.",
    },
    "vnc": {
        "name": "VNC",
        "category": "Remote access and management",
        "what": "Screen sharing - a remote view and control of the desktop.",
        "why": "Many VNC setups use one shared password and no encryption, so whoever reaches the port may take over the screen.",
        "action": "Require a strong password and tunnel it, or restrict it to a single management host.",
    },
    "webmin": {
        "name": "Webmin",
        "category": "Remote access and management",
        "what": "A web control panel that administers the whole machine - users, services and files.",
        "why": "It is remote administration behind one login; a weak password or an old version hands over the server.",
        "action": "Prefer direct SSH administration, or limit it to one management address.",
    },
    "adb-free": {
        "name": "Android Debug Bridge (ADB)",
        "category": "Remote access and management",
        "what": "A debug channel that lets a computer install apps and run commands as the phone's user.",
        "why": "Network ADB usually has no password at all, so anyone who reaches it controls the device, including its data.",
        "action": "Turn developer options and wireless debugging off when they are not in use.",
    },
    "wsman": {
        "name": "WinRM (PowerShell Remoting)",
        "category": "Remote access and management",
        "what": "Runs PowerShell commands on a Windows machine over the network.",
        "why": "It is remote command execution with administrative rights when the account qualifies, and a common way to move sideways after one machine is taken.",
        "action": "Approve only for the management host that actually needs it.",
    },
    "wsmans": {
        "name": "WinRM over HTTPS",
        "category": "Remote access and management",
        "what": "The encrypted form of WinRM remote management.",
        "why": "Same remote-command power as WinRM; the traffic is protected, so the login is the remaining risk.",
        "action": "Approve only where central management needs it.",
    },
    "exec": {
        "name": "rexec (remote exec)",
        "category": "Remote access and management",
        "what": "An old service that runs a single command on the remote machine on request.",
        "why": "It is plain text, has weak or no authentication, and runs as a real user - a classic way in on old Unix hosts.",
        "action": "Disable it and use SSH instead.",
    },
    "login": {
        "name": "rlogin",
        "category": "Remote access and management",
        "what": "An old plain-text remote login for Unix hosts.",
        "why": "It trusts the network and sends the login in clear text, so it can be captured or bypassed.",
        "action": "Disable it and use SSH.",
    },
    "shell": {
        "name": "rsh (remote shell)",
        "category": "Remote access and management",
        "what": "An old service that gives a remote shell with no password prompt.",
        "why": "It trusts the source address instead of a password, so anything that can reach or spoof the port gets a shell.",
        "action": "Disable it and use SSH.",
    },
    "asf-rmcp": {
        "name": "IPMI / BMC",
        "category": "Remote access and management",
        "what": "Out-of-band server management - power control and console, on the server's own management chip.",
        "why": "These chips have a long history of hard-coded passwords and unfixable flaws, and they work below the operating system.",
        "action": "Keep the management network separate, and never expose it to the general LAN if it can be avoided.",
    },
    "docker": {
        "name": "Docker API",
        "category": "Remote access and management",
        "what": "The Docker control API - it builds, runs and deletes containers, and can mount the host's files.",
        "why": "Control of the daemon is effectively root on the machine, and leaving this port open without TLS is a documented route to a full takeover.",
        "action": "Never expose it. Use a restricted socket proxy, or TLS with client certificates.",
    },
    "docker-s": {
        "name": "Docker API over TLS",
        "category": "Remote access and management",
        "what": "The Docker control API with encryption.",
        "why": "Encryption protects the wire, but the API still grants host-level control to whoever holds a valid certificate.",
        "action": "Keep it on the management host and issue a certificate per client.",
    },
    # ------------------------------------------------------------------
    # File sharing and transfer
    # ------------------------------------------------------------------
    "ftp": {
        "name": "FTP",
        "category": "File sharing and transfer",
        "what": "File transfer with a plain-text username and password.",
        "why": "Credentials and contents cross the network unencrypted, and anonymous access is often left switched on.",
        "action": "Prefer SFTP or FTPS; if FTP is required, isolate it and keep the access log.",
    },
    "ftp-data": {
        "name": "FTP data channel",
        "category": "File sharing and transfer",
        "what": "The port an FTP transfer actually moves the file over.",
        "why": "It exists only alongside FTP, so it inherits the same plain-text weakness.",
        "action": "Treat it as part of FTP: replace or isolate the whole service.",
    },
    "ftps": {
        "name": "FTPS",
        "category": "File sharing and transfer",
        "what": "FTP wrapped in TLS encryption.",
        "why": "The transfer is protected, but the login can still be weak and old FTP servers carry known bugs.",
        "action": "Fine where genuinely needed; keep the server patched.",
    },
    "tftp": {
        "name": "TFTP",
        "category": "File sharing and transfer",
        "what": "A bare file transfer with no login at all, used by simple devices.",
        "why": "There is no authentication, so any host that reaches it can read or write files - routers and phones are common victims.",
        "action": "Allow it only between the device and the server that provisions it.",
    },
    "microsoft-ds": {
        "name": "SMB / Windows file sharing",
        "category": "File sharing and transfer",
        "what": "Windows file and printer sharing, and the door to remote administration.",
        "why": "It is how ransomware spreads from one machine to the next, and it has carried several unauthenticated or wormable flaws.",
        "action": "Keep it off any machine that does not serve files, and block it at the network edge.",
    },
    "netbios-ssn": {
        "name": "NetBIOS session",
        "category": "File sharing and transfer",
        "what": "The legacy session service that carries SMB traffic on old Windows networks.",
        "why": "It is the same file-sharing exposure as SMB, reached by an older path that is often forgotten.",
        "action": "Block ports 137-139 where file sharing is not needed.",
    },
    "nfs": {
        "name": "NFS",
        "category": "File sharing and transfer",
        "what": "Unix file sharing - a remote folder mounted as if it were local.",
        "why": "Shares are often exported to any host and trust client-side users, so a wrong export exposes files.",
        "action": "Export to named hosts only, and check the share list before approving.",
    },
    "nfs-or-iis": {
        "name": "NFS or IIS (port 1025)",
        "category": "File sharing and transfer",
        "what": "A first free port above 1024 that Windows or Unix sometimes registers a service on.",
        "why": "The port number alone does not identify the service, so it is treated as unknown until the scan identifies it.",
        "action": "Read the product or banner on the scan page, then approve or block by name.",
    },
    "afp": {
        "name": "AFP (Apple file sharing)",
        "category": "File sharing and transfer",
        "what": "Apple Filing Protocol - Mac file sharing.",
        "why": "It exposes shared folders and, in older versions, the login too. Deprecated, but still found on Macs and NAS boxes.",
        "action": "Move to SMB file sharing where the device supports it.",
    },
    "afs3-fileserver": {
        "name": "AFS file service",
        "category": "File sharing and transfer",
        "what": "The Andrew File System's file server for shared storage.",
        "why": "It is part of a distributed file system, so reaching it can mean reading an organisation's shared files.",
        "action": "Allow it only within its own AFS cell.",
    },
    "rsync": {
        "name": "rsync",
        "category": "File sharing and transfer",
        "what": "Fast file synchronisation, commonly used for backups and mirrors.",
        "why": "Configured as an anonymous module it lets anyone copy or overwrite files, and it is a known way to expose a backup store.",
        "action": "Require authentication and restrict it to the backup host.",
    },
    "iscsi": {
        "name": "iSCSI",
        "category": "File sharing and transfer",
        "what": "Makes a disk on another machine look like a local disk.",
        "why": "It is raw block storage. Anyone who connects can often read or overwrite the disk at the level below the file system.",
        "action": "Keep it on a dedicated storage network with authentication.",
    },
    # ------------------------------------------------------------------
    # Databases and data stores
    # ------------------------------------------------------------------
    "mysql": {
        "name": "MySQL / MariaDB",
        "category": "Databases and data stores",
        "what": "A relational database server - the data behind most web applications.",
        "why": "An open database can mean reading or changing everything in it, and older bind-all setups accept remote logins.",
        "action": "Bind it to localhost, or approve it only for the application host with a least-privilege account.",
    },
    "postgresql": {
        "name": "PostgreSQL",
        "category": "Databases and data stores",
        "what": "A relational database server.",
        "why": "Same as any database: exposed means a target for credential guessing and an easy way to publish data.",
        "action": "Restrict it to the application host.",
    },
    "ms-sql-s": {
        "name": "Microsoft SQL Server",
        "category": "Databases and data stores",
        "what": "Microsoft's database server.",
        "why": "A favourite target for password guessing and for the built-in 'sa' account, and it has carried remote-code flaws.",
        "action": "Keep it off the network except from the app server, and review the login mode.",
    },
    "ms-sql-m": {
        "name": "SQL Server Browser",
        "category": "Databases and data stores",
        "what": "A small helper that tells clients which port the SQL Server is listening on.",
        "why": "On its own it only answers questions, but it advertises that a database is here and on which port.",
        "action": "Approve only alongside an approved SQL Server.",
    },
    "oracle-tns": {
        "name": "Oracle database listener",
        "category": "Databases and data stores",
        "what": "The front door that hands clients to an Oracle database.",
        "why": "An exposed listener can hand out details of the instance and, in older versions, be abused to run commands.",
        "action": "Restrict it to the application host and keep the listener patched.",
    },
    "redis": {
        "name": "Redis",
        "category": "Databases and data stores",
        "what": "A very fast in-memory data store, often used for caches and sessions.",
        "why": "It has shipped with no password by default, and its admin commands can write files or run code - a frequent route to a full takeover.",
        "action": "Require a password, bind it to localhost, and never leave it open on a LAN.",
    },
    "mongodb": {
        "name": "MongoDB",
        "category": "Databases and data stores",
        "what": "A document database.",
        "why": "It has shipped with no authentication by default, and internet-wide scans keep finding it holding whole caches of data.",
        "action": "Enable authentication and bind it to where the application runs.",
    },
    # CouchDB has no entry in portscan.SERVICES, but it is named in the risky
    # service set, so it needs a description for the risk table.
    "couchdb": {
        "name": "CouchDB",
        "category": "Databases and data stores",
        "what": "A document database with a built-in web interface.",
        "why": "Its admin console shares the same port, so an open instance is easy to take over.",
        "action": "Set the admin password, or keep it off the network.",
    },    "elasticsearch": {
        "name": "Elasticsearch",
        "category": "Databases and data stores",
        "what": "A search and log database with a REST API.",
        "why": "Installed without authentication, it publishes every indexed document to anyone who asks - and it can run scripts.",
        "action": "Turn on authentication and keep it behind the application.",
    },
    "kibana": {
        "name": "Kibana",
        "category": "Databases and data stores",
        "what": "The web dashboard for Elasticsearch.",
        "why": "It usually has no login of its own and shows whatever the index holds, so it can leak the whole log store.",
        "action": "Put it behind authentication and off the general LAN.",
    },
    "memcache": {
        "name": "Memcached",
        "category": "Databases and data stores",
        "what": "A shared in-memory cache used to speed up web applications.",
        "why": "There is no authentication - the cache is shared with whoever connects, which has been used to leak sessions and to amplify attacks.",
        "action": "Bind it to localhost or the application host only.",
    },
    # ------------------------------------------------------------------
    # Web and app servers
    # ------------------------------------------------------------------
    "http": {
        "name": "HTTP (web)",
        "category": "Web and app servers",
        "what": "A plain web server - pages and APIs without encryption.",
        "why": "Anyone on the path can read and change the traffic, and a default page often advertises the software and version.",
        "action": "Move to HTTPS; if HTTP only redirects, that is usually fine.",
    },
    "https": {
        "name": "HTTPS (web)",
        "category": "Web and app servers",
        "what": "An encrypted web server.",
        "why": "Encryption protects the traffic, but the site behind it still has a login and a version, so patching and credentials matter.",
        "action": "Keep it patched, and check what the page is before approving.",
    },
    "http-alt": {
        "name": "HTTP on an alternative port",
        "category": "Web and app servers",
        "what": "A web server on a non-standard port, common for admin pages and application dashboards.",
        "why": "These are often device admin panels with a default password and no encryption.",
        "action": "Identify the page and change any default password before approving.",
    },
    "https-alt": {
        "name": "HTTPS on an alternative port",
        "category": "Web and app servers",
        "what": "The same web service, encrypted, on a non-standard port.",
        "why": "Encryption protects the wire; the risk is a weak login or an out-of-date version behind it.",
        "action": "Check the certificate and the page, then approve by name.",
    },
    "http-proxy": {
        "name": "HTTP proxy",
        "category": "Web and app servers",
        "what": "A service that fetches web pages on behalf of a client.",
        "why": "An open proxy lets outsiders route their traffic through this network, hiding where it really came from.",
        "action": "Allow only if it is a deliberate proxy, and confirm it is not open to anyone.",
    },
    "squid-http": {
        "name": "Squid proxy",
        "category": "Web and app servers",
        "what": "A caching web proxy.",
        "why": "Left open, it becomes a relay for other people's traffic and a way to reach otherwise-unreachable networks.",
        "action": "Restrict it by client address, or disable it.",
    },
    "socks": {
        "name": "SOCKS proxy",
        "category": "Web and app servers",
        "what": "A general-purpose proxy that forwards any kind of connection.",
        "why": "Open, it lets outsiders tunnel arbitrary traffic through this network and reach hosts that are not directly reachable.",
        "action": "Restrict it by client, or disable it.",
    },
    "sun-answerbook": {
        "name": "Application web port (8888)",
        "category": "Web and app servers",
        "what": "A general-purpose web/application port used by many tools, notebooks and dashboards.",
        "why": "What runs here is application-specific and often has no login at all.",
        "action": "Identify the application before approving it.",
    },
    "cslistener": {
        "name": "Application listener (9000)",
        "category": "Web and app servers",
        "what": "A generic application port, often a web dashboard or an API.",
        "why": "Unidentified and frequently unprotected, so it is treated as a risk until its page is known.",
        "action": "Read the product or banner and approve by name if it is genuine.",
    },
    "zeus-admin": {
        "name": "Web administration (9090)",
        "category": "Web and app servers",
        "what": "A web management listener, often a monitoring or admin dashboard.",
        "why": "It is an administration surface, so a weak or default login is the usual way in.",
        "action": "Put it behind a strong login or restrict it to the admin host.",
    },
    "plex": {
        "name": "Plex media server",
        "category": "Web and app servers",
        "what": "A home media server that streams video and music.",
        "why": "It is a personal service that can expose media and a login, and out-of-date versions have had serious flaws.",
        "action": "Keep it patched and, where possible, off untrusted networks.",
    },
    "sun-sr-https": {
        "name": "Kubernetes API server",
        "category": "Web and app servers",
        "what": "The control endpoint of a Kubernetes cluster - deploy, run and read everything in it.",
        "why": "Reaching it with a valid token means control of every workload, and misconfigured clusters leave it open.",
        "action": "Restrict it to the admin network and require authentication.",
    },
    # ------------------------------------------------------------------
    # Mail
    # ------------------------------------------------------------------
    "smtp": {
        "name": "SMTP (sending mail)",
        "category": "Mail",
        "what": "The service that accepts and relays outgoing email.",
        "why": "A relay left open lets spammers send through your network and damages its reputation.",
        "action": "Allow only to the intended mail server, and confirm it needs a login to relay.",
    },
    "smtps": {
        "name": "SMTP over TLS",
        "category": "Mail",
        "what": "Mail submission with encryption.",
        "why": "The wire is protected; the risk is an open relay or weak credentials.",
        "action": "Allow only for approved mail clients.",
    },
    "submission": {
        "name": "Mail submission (587)",
        "category": "Mail",
        "what": "The port mail clients use to hand over outgoing messages.",
        "why": "It should require a login; without one it can be abused to send mail.",
        "action": "Confirm authentication is required.",
    },
    "pop3": {
        "name": "POP3 (receiving mail)",
        "category": "Mail",
        "what": "Downloads mail from a mailbox, in plain text.",
        "why": "The password travels unencrypted, so it can be captured on the network.",
        "action": "Prefer IMAP over TLS, and keep POP3 only for legacy clients if it must exist.",
    },
    "pop3s": {
        "name": "POP3 over TLS",
        "category": "Mail",
        "what": "Encrypted mail download.",
        "why": "The transport is protected; the mailbox password is the remaining risk.",
        "action": "Fine where needed; enforce strong mail passwords.",
    },
    "imap": {
        "name": "IMAP (receiving mail)",
        "category": "Mail",
        "what": "Reads and manages mail on the server, in plain text.",
        "why": "Credentials and messages are sent unencrypted.",
        "action": "Use IMAP over TLS instead.",
    },
    "imaps": {
        "name": "IMAP over TLS",
        "category": "Mail",
        "what": "Encrypted mail reading and management.",
        "why": "Protected on the wire; the account password is the remaining risk.",
        "action": "Fine where needed.",
    },
    "nntp": {
        "name": "NNTP",
        "category": "Mail",
        "what": "The old Usenet news protocol.",
        "why": "It is almost never needed on a modern network, so its presence is itself a signal.",
        "action": "Block it unless there is a real news server.",
    },
    # ------------------------------------------------------------------
    # Directory, identity and RPC
    # ------------------------------------------------------------------
    "ldap": {
        "name": "LDAP",
        "category": "Directory, identity and RPC",
        "what": "The directory that holds users, groups and computers.",
        "why": "Simple LDAP sends the bind password in clear text, and a directory that allows anonymous reads publishes the whole organisation chart.",
        "action": "Use LDAPS and block anonymous binds.",
    },
    "ldaps": {
        "name": "LDAP over TLS",
        "category": "Directory, identity and RPC",
        "what": "The directory service with encryption.",
        "why": "The wire is safe; a weak bind account still exposes the directory.",
        "action": "Approve only for hosts that really need directory access.",
    },
    "kerberos-sec": {
        "name": "Kerberos",
        "category": "Directory, identity and RPC",
        "what": "The authentication service behind Windows domains - it issues the tickets that prove who you are.",
        "why": "It is the key to the domain, and exposed or unpatched it is a target for ticket attacks.",
        "action": "Allow it only to domain controllers, from domain machines.",
    },
    "domain": {
        "name": "DNS",
        "category": "Directory, identity and RPC",
        "what": "Resolves names to addresses - the phone book of the network.",
        "why": "A DNS server that answers everyone can be used to map the network, and a misconfigured one can be tricked into sending clients elsewhere.",
        "action": "Restrict recursive queries to the local network.",
    },
    "rpcbind": {
        "name": "rpcbind / portmapper",
        "category": "Directory, identity and RPC",
        "what": "Tells clients which port each ONC RPC service is listening on.",
        "why": "It reveals other services and has been used to amplify attacks; by itself it mostly leaks information.",
        "action": "Firewall it, and allow it only between hosts that need the RPC services.",
    },
    "msrpc": {
        "name": "MS RPC endpoint mapper (135)",
        "category": "Directory, identity and RPC",
        "what": "The Windows service that points clients at the right internal RPC service.",
        "why": "It is the doorway to many Windows services, so it is scanned first and abused for lateral movement.",
        "action": "Keep it behind the firewall and do not allow it from outside the LAN.",
    },
    "netbios-ns": {
        "name": "NetBIOS name service",
        "category": "Directory, identity and RPC",
        "what": "The legacy way Windows machines announce and find each other's names.",
        "why": "It publishes the machine's name and workgroup, and it has been used to poison name lookups.",
        "action": "Block ports 137-139 where legacy name sharing is not needed.",
    },
    "netbios-dgm": {
        "name": "NetBIOS datagram",
        "category": "Directory, identity and RPC",
        "what": "The broadcast side of legacy NetBIOS naming and messaging.",
        "why": "Mostly informational, but it reveals hosts and can carry spoofed messages.",
        "action": "Block it with the other NetBIOS ports where they are not needed.",
    },
    # ------------------------------------------------------------------
    # Network infrastructure and VPN
    # ------------------------------------------------------------------
    "dhcp": {
        "name": "DHCP",
        "category": "Network infrastructure and VPN",
        "what": "Hands out IP addresses to devices joining the network.",
        "why": "A rogue DHCP server can point new devices at a false gateway and watch their traffic.",
        "action": "Allow DHCP only from the real server, and watch for a second one.",
    },
    "ntp": {
        "name": "NTP",
        "category": "Network infrastructure and VPN",
        "what": "Keeps the clocks in step across the network.",
        "why": "Low risk by itself, though old versions have been abused to amplify attacks.",
        "action": "Fine to allow; keep it patched.",
    },
    "snmp": {
        "name": "SNMP",
        "category": "Network infrastructure and VPN",
        "what": "Reads device status and settings - routers, switches, printers and servers.",
        "why": "Versions 1 and 2c send a community password in clear text, and it is often left at the default 'public', which exposes device details and sometimes allows them to be rewritten.",
        "action": "Use SNMPv3, or change the community string and allow only the monitoring host.",
    },
    "snmptrap": {
        "name": "SNMP traps",
        "category": "Network infrastructure and VPN",
        "what": "The channel devices push alerts and events over.",
        "why": "It carries management detail out of the device; the exposure is smaller than SNMP itself, but it belongs on the management network.",
        "action": "Allow it only from the monitoring host.",
    },
    "bgp": {
        "name": "BGP",
        "category": "Network infrastructure and VPN",
        "what": "The routing protocol that decides how the wider internet reaches a network.",
        "why": "If it is reachable from the wrong place, routes can be advertised falsely and traffic silently intercepted.",
        "action": "Allow it only with the routing peers, and with authentication.",
    },
    "route": {
        "name": "RIP routing",
        "category": "Network infrastructure and VPN",
        "what": "An old routing protocol that exchanges routes automatically.",
        "why": "It accepts updates with little or no authentication, so a wrong host can add itself as a route.",
        "action": "Disable it in favour of a modern routing setup.",
    },
    "isakmp": {
        "name": "IPsec / IKE",
        "category": "Network infrastructure and VPN",
        "what": "Sets up the encrypted tunnels of a VPN.",
        "why": "It is the front door to a VPN and carries the authentication, so its configuration and version matter.",
        "action": "Confirm it belongs to a known VPN, and keep it patched.",
    },
    "openvpn": {
        "name": "OpenVPN",
        "category": "Network infrastructure and VPN",
        "what": "A remote-access VPN built on TLS.",
        "why": "It gives access inside the network after a login, so a reused certificate or password is the way in.",
        "action": "Confirm it is a deliberate VPN, and revoke unused profiles.",
    },
    "pptp": {
        "name": "PPTP VPN",
        "category": "Network infrastructure and VPN",
        "what": "An old VPN protocol that is no longer considered safe.",
        "why": "Its encryption has been broken for years, and the password is sent in a form that can be cracked.",
        "action": "Replace it with a modern VPN such as IPsec or OpenVPN.",
    },
    "upnp": {
        "name": "UPnP / SSDP",
        "category": "Network infrastructure and VPN",
        "what": "A discovery service that lets devices find each other and often opens router ports on request.",
        "why": "Any program on the network can ask the router to expose an internal service, which quietly defeats the firewall.",
        "action": "Turn UPnP off on the router unless a device truly needs it.",
    },
    "sip": {
        "name": "SIP",
        "category": "Network infrastructure and VPN",
        "what": "Sets up voice and video calls.",
        "why": "Exposed SIP servers are probed for toll fraud and, in older builds, for remote flaws.",
        "action": "Keep it inside the VoIP network with authentication.",
    },
    "rtsp": {
        "name": "RTSP",
        "category": "Network infrastructure and VPN",
        "what": "Streams video - cameras and media servers.",
        "why": "Many cameras ship with a default password and no encryption, so the feed and sometimes the whole device are open.",
        "action": "Update the camera firmware, change the password, and keep it off the general LAN.",
    },
    # ------------------------------------------------------------------
    # Messaging and brokers
    # ------------------------------------------------------------------
    "amqp": {
        "name": "AMQP (message broker)",
        "category": "Messaging and brokers",
        "what": "The queue a set of applications uses to pass messages to each other.",
        "why": "The broker often carries the application's most sensitive traffic, and weak or default credentials expose it.",
        "action": "Require authentication and restrict it to the applications that use it.",
    },
    "mqtt": {
        "name": "MQTT",
        "category": "Messaging and brokers",
        "what": "A lightweight messaging protocol for sensors and smart devices.",
        "why": "Brokers frequently allow anonymous publish and subscribe, so anyone can read or forge device messages.",
        "action": "Turn off anonymous access and use a credential per device.",
    },
    # ------------------------------------------------------------------
    # Printing, discovery and management
    # ------------------------------------------------------------------
    "printer": {
        "name": "LPD printing",
        "category": "Printing, discovery and management",
        "what": "The old Unix print service.",
        "why": "It can be used to send print jobs, and the print protocol has had command-based flaws.",
        "action": "Allow it only from print clients or a print server.",
    },
    "ipp": {
        "name": "IPP printing",
        "category": "Printing, discovery and management",
        "what": "The modern printing protocol, used by phones and computers to find and drive printers.",
        "why": "Mostly informational; the printer's own web page and its default password are the real risk.",
        "action": "Fine to allow; change the printer's admin password.",
    },
    "jetdirect": {
        "name": "Raw printing (JetDirect)",
        "category": "Printing, discovery and management",
        "what": "A direct print channel that accepts a raw job on port 9100.",
        "why": "Anyone who reaches it can print anything, and it has been used to attack printers and read their stored jobs.",
        "action": "Allow it only from the print server.",
    },
    "wsdapi": {
        "name": "WSD (device discovery)",
        "category": "Printing, discovery and management",
        "what": "How Windows finds printers and other devices on the network.",
        "why": "It reveals what is on the network, and a fake service has been used to redirect devices to an attacker.",
        "action": "Allow it only if device discovery is actually in use.",
    },
    # ------------------------------------------------------------------
    # Phones and mobile
    # ------------------------------------------------------------------
    "android-gcm": {
        "name": "Android push notifications",
        "category": "Phones and mobile",
        "what": "The channel Google uses to wake Android apps with push messages.",
        "why": "It is an outbound connection a phone makes, so a listening service here is unusual and worth a second look.",
        "action": "Confirm it is the phone's own connection.",
    },
    "iphone-sync": {
        "name": "iPhone synchronisation",
        "category": "Phones and mobile",
        "what": "The port an iPhone answers on for sync and pairing.",
        "why": "It is what makes a phone visible during discovery; pairing should still ask for consent on the phone itself.",
        "action": "Expected on iPhones - keep the pairing confirmations switched on.",
    },
    # ------------------------------------------------------------------
    # Unidentified
    # ------------------------------------------------------------------
    "unknown": {
        "name": "Unidentified service",
        "category": "Unidentified",
        "what": "The port is open, but nothing in PortWatch's list says what the service is.",
        "why": "Some ports live in the dynamic range, where Windows and other systems hand out temporary numbers, so the same port can be a different thing on each machine.",
        "action": "Read the product and banner on the scan page, or look the port up on the Port reference page.",
    },
}


def _ports_by_service() -> Dict[str, List[int]]:
    """Invert the port map, so an entry can name every port it is seen on."""
    out: Dict[str, List[int]] = {}
    for port, service in SERVICES.items():
        key = (service or "").lower().strip()
        out.setdefault(key, []).append(port)
    return {k: sorted(v) for k, v in out.items()}


PORTS_BY_SERVICE = _ports_by_service()


def port_range(port: Optional[int]) -> str:
    """The IANA range a port number falls in, as a plain word."""
    try:
        value = int(port)
    except (TypeError, ValueError):
        return ""
    if value < 1024:
        return "well-known"
    if value < 49152:
        return "registered"
    return "dynamic"


def _canonical(service: str) -> str:
    key = (service or "").lower().strip()
    return ALIASES.get(key, key)


def known_service(service: str) -> bool:
    return _canonical(service) in SERVICE_INFO


def ports_label(service: str, port: Optional[int] = None, protocol: str = "tcp") -> str:
    """'3389/tcp', or every port the service is known on when none is given."""
    if port is not None:
        try:
            return f"{int(port)}/{protocol or 'tcp'}"
        except (TypeError, ValueError):
            pass
    ports = PORTS_BY_SERVICE.get(_canonical(service), [])
    return ", ".join(f"{p}/tcp" for p in ports)


def port_info(service: str, port: Optional[int] = None, protocol: str = "tcp") -> Dict[str, Any]:
    """The full fact sheet for one service, with the live risk attached.

    Risk and band are read from the classifier, so an override set on the Risk
    table page is reflected everywhere this is shown. An unknown service gets an
    honest fallback that names the port's range instead of inventing a service.
    """
    from core.classifier import classify_severity, get_base_risk, overrides

    raw = (service or "").strip().lower()
    key = _canonical(raw)
    entry = SERVICE_INFO.get(key)
    known = entry is not None
    if not known:
        entry = _fallback(raw, port)

    override_map = overrides()
    overridden = bool((key and key in override_map) or (raw and raw in override_map))
    risk = get_base_risk(key or raw)
    band = classify_severity(key or raw)

    return {
        "service": raw or "unknown",
        "key": key or raw,
        "name": entry["name"],
        "category": entry["category"],
        "what": entry["what"],
        "why": entry["why"],
        "action": entry["action"],
        "ports": ports_label(key, port, protocol),
        "port": port,
        "risk": risk,
        "band": band,
        "overridden": overridden,
        "known": known,
        "range": port_range(port),
    }


def _fallback(service: str, port: Optional[int]) -> Dict[str, str]:
    """Wording for a service that is not in the table. No invented identity."""
    rng = port_range(port)
    where = {
        "well-known": "This is in the well-known range (0-1023), which is reserved for the core "
                      "internet services, so any other service here is unusual.",
        "registered": "This is in the registered range (1024-49151), where applications and vendors "
                      "register their own numbers.",
        "dynamic": "This is in the dynamic range (49152-65535), where Windows and other systems hand "
                   "out temporary numbers - the same port can be a different service on another machine.",
    }.get(rng, "PortWatch has no port number to judge the range from here.")
    return {
        "name": f"Unidentified service ({service or 'no name'})",
        "category": "Unidentified",
        "what": "The port answered, but the service name does not match anything in PortWatch's list.",
        "why": f"{where} Until the service is identified, PortWatch treats it as High.",
        "action": "Read the product and banner on the scan page, or look the port up on the Port reference page.",
    }


def reference_rows() -> List[Dict[str, Any]]:
    """Every known service, grouped by category, for the Port reference page.

    Risk is attached per row so the page sorts highest-risk first inside each
    group, and an Administrator override changes that order immediately.
    """
    buckets: Dict[str, List[Dict[str, Any]]] = {c: [] for c in CATEGORY_ORDER}
    for service in SERVICE_INFO:
        info = port_info(service)
        buckets.setdefault(info["category"], []).append(info)
    groups = []
    for category in CATEGORY_ORDER:
        rows = sorted(buckets.get(category, []),
                      key=lambda r: (-r["risk"], r["name"].lower()))
        if rows:
            groups.append({"category": category, "rows": rows})
    for extra in sorted(buckets):
        if extra in CATEGORY_ORDER:
            continue
        if buckets[extra]:
            groups.append({"category": extra,
                           "rows": sorted(buckets[extra],
                                          key=lambda r: (-r["risk"], r["name"].lower()))})
    return groups


def service_count() -> int:
    return len(SERVICE_INFO)


def preview_map() -> Dict[str, Dict[str, Any]]:
    """Facts keyed by port, for the allowlist form's live preview.

    Keyed by the port string so the browser can look an entry up directly from
    the port the operator picked, with no round trip.
    """
    out: Dict[str, Dict[str, Any]] = {}
    for port, service in SERVICES.items():
        info = port_info(service, port)
        out[str(port)] = {
            "service": info["service"], "name": info["name"], "what": info["what"],
            "why": info["why"], "action": info["action"], "risk": info["risk"],
            "band": info["band"],
        }
    return out
