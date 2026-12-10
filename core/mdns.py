"""Minimal mDNS (Bonjour) responder - no third-party dependency.

Advertises exactly one A record, ``<name>.local -> this machine's LAN address``,
so a phone or another PC can open ``http://<name>.local:<port>`` instead of
typing an IP. It is pure standard library, so it survives being frozen into
``PortWatch.exe`` by PyInstaller with no extra hidden imports.

Reach: iPhone, iPad, macOS and Windows resolve ``.local`` names natively, so
those devices get the friendly name. Many Android browsers do not implement
mDNS and will still need the IP address - that is a platform limit, not a bug.

Failure is always non-fatal: if the socket cannot be opened the responder just
does nothing, and the address printed by the launcher still works.
"""
from __future__ import annotations

import socket
import struct
import threading
import time

MULTICAST = "224.0.0.251"
_MDNS_PORT = 5353
_ANY = "0.0.0.0"

_TYPE_A = 1
_TYPE_ANY = 255
_CLASS_IN = 1
_CACHE_FLUSH = 0x8000
_TTL = 120


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.strip(".").split("."):
        raw = label.encode("ascii", "ignore")
        if not raw or len(raw) > 63:
            continue
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def _read_name(data: bytes, off: int):
    """Read a (possibly name-compressed) DNS name; return (name, next_offset)."""
    labels = []
    jumped = False
    end = off
    guard = 0
    while off < len(data) and guard < 128:
        guard += 1
        length = data[off]
        if length == 0:
            off += 1
            if not jumped:
                end = off
            break
        if length & 0xC0 == 0xC0:
            if off + 2 > len(data):
                break
            pointer = struct.unpack(">H", data[off:off + 2])[0] & 0x3FFF
            if not jumped:
                end = off + 2
            off = pointer
            jumped = True
            continue
        off += 1
        labels.append(data[off:off + length].decode("latin1", "ignore"))
        off += length
        if not jumped:
            end = off
    return ".".join(labels), end


def _answer_record(fqdn: str, ip: str) -> bytes:
    return (_encode_name(fqdn)
            + struct.pack(">HHIH", _TYPE_A, _CLASS_IN | _CACHE_FLUSH, _TTL, 4)
            + socket.inet_aton(ip))


def _query_response(fqdn: str, ip: str) -> bytes:
    """A response to a question: echoes the question, adds the A answer."""
    header = struct.pack(">HHHHHH", 0, 0x8400, 1, 1, 0, 0)  # QR=1, AA=1
    question = _encode_name(fqdn) + struct.pack(">HH", _TYPE_A, _CLASS_IN)
    return header + question + _answer_record(fqdn, ip)


def _announcement(fqdn: str, ip: str) -> bytes:
    """An unsolicited announcement: no question, one answer."""
    header = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0)
    return header + _answer_record(fqdn, ip)


class MdnsResponder(threading.Thread):
    """Advertise ``name.local`` -> ``ip`` on the LAN. Daemon thread."""

    def __init__(self, name: str, ip: str, ttl: int = _TTL):
        super().__init__(name="portwatch-mdns", daemon=True)
        if not name.endswith(".local"):
            name = name + ".local"
        self.fqdn = name
        self.ip = ip
        self._ttl = ttl
        self._sock = None
        self._stop = threading.Event()

    def stop(self):
        self._stop.set()
        sock = self._sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _send(self, payload: bytes):
        try:
            self._sock.sendto(payload, (MULTICAST, _MDNS_PORT))
        except OSError:
            pass

    def _open(self) -> bool:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM,
                                 socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except (AttributeError, OSError):
                pass
            sock.bind((_ANY, _MDNS_PORT))
            # Join the group on every interface (INADDR_ANY) and again on the
            # LAN address specifically, so a query arriving on Wi-Fi is heard.
            for membership in (_ANY, self.ip):
                try:
                    mreq = struct.pack("4s4s", socket.inet_aton(MULTICAST),
                                       socket.inet_aton(membership))
                    sock.setsockopt(socket.IPPROTO_IP,
                                    socket.IP_ADD_MEMBERSHIP, mreq)
                except OSError:
                    continue
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            except OSError:
                pass
            # Send out the LAN interface, not whatever the routing table would
            # otherwise pick. A machine with a VPN or a virtual adapter up will
            # else multicast the announcement out of the wrong interface and no
            # phone on the Wi-Fi will ever hear it.
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                                socket.inet_aton(self.ip))
            except OSError:
                pass
            sock.settimeout(0.5)
            self._sock = sock
            return True
        except OSError:
            return False

    def run(self):
        if not self._open():
            return
        payload = _query_response(self.fqdn, self.ip)
        announce = _announcement(self.fqdn, self.ip)
        # Announce twice at start (mDNS does this to beat packet loss), then
        # only when asked, re-announcing every couple of minutes.
        self._send(announce)
        time.sleep(0.2)
        self._send(announce)
        last_announce = time.monotonic()

        target = self.fqdn.lower()
        while not self._stop.is_set():
            try:
                data, _addr = self._sock.recvfrom(9000)
            except socket.timeout:
                data = None
            except OSError:
                break
            if data:
                try:
                    qd = struct.unpack(">H", data[4:6])[0]
                    off = 12
                    for _ in range(qd):
                        qname, off = _read_name(data, off)
                        if off + 4 > len(data):
                            break
                        qtype, _qclass = struct.unpack(">HH", data[off:off + 4])
                        off += 4
                        if (qname.lower() == target
                                and qtype in (_TYPE_A, _TYPE_ANY)):
                            self._send(payload)
                            break
                except Exception:
                    pass
            if time.monotonic() - last_announce > 110:
                self._send(announce)
                last_announce = time.monotonic()


def start(name: str, ip: str):
    """Start a responder thread. Returns it, or None when there is no LAN IP."""
    if not ip:
        return None
    responder = MdnsResponder(name, ip)
    responder.start()
    return responder
