#!/usr/bin/env python3
"""NetKit for a-Shell: a phone-side network dashboard.

Runs a tiny web server on 127.0.0.1 inside a-Shell and opens it in a-Shell's
built-in browser. Everything (scan, ping, MQTT, SSH commands) runs on the
iPhone itself, on whatever network it is connected to.

    python3 netkit.py            # start and open the dashboard
    python3 netkit.py --no-browser --port 8765

Standard library only (a-Shell's pip can't install compiled packages).
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import errno
import json
import re
import os
import random
import secrets
import selectors
import socket
import ssl
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(HERE, "netkit_data.json")
UI_FILE = os.path.join(HERE, "netkit_ui.html")

SCAN_PORTS = [22, 80, 443, 445, 554, 1883, 3389, 5000, 5900, 8080, 8443, 8883, 9100, 62078]
QUICK_PORTS = [80, 443, 22, 62078, 445, 8080]  # liveness probe for hosts that ignore ping
SERVICES = {21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http", 443: "https", 445: "smb",
            554: "rtsp", 1883: "mqtt", 3389: "rdp", 5000: "upnp", 5900: "vnc", 8080: "http-alt",
            8443: "https-alt", 8883: "mqtts", 9100: "printer", 62078: "apple-sync", 3306: "mysql",
            5432: "postgres", 6379: "redis", 3000: "dev", 8000: "http-dev", 9000: "dev", 9090: "dev"}


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


# ============================================================================
# IPv4 helpers and interface discovery
# ============================================================================
def ip2int(s: str) -> int:
    return struct.unpack("!I", socket.inet_aton(s))[0]


def int2ip(v: int) -> str:
    return socket.inet_ntoa(struct.pack("!I", v & 0xFFFFFFFF))


def resolve(host: str):
    host = host.strip()
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


class _IfAddrs(ctypes.Structure):
    pass


_IfAddrs._fields_ = [
    ("ifa_next", ctypes.POINTER(_IfAddrs)),
    ("ifa_name", ctypes.c_char_p),
    ("ifa_flags", ctypes.c_uint),
    ("ifa_addr", ctypes.c_void_p),
    ("ifa_netmask", ctypes.c_void_p),
    ("ifa_dstaddr", ctypes.c_void_p),
    ("ifa_data", ctypes.c_void_p),
]


def _sockaddr_ipv4(ptr):
    """Return dotted IPv4 from a sockaddr*, or None. Handles BSD (sa_len) and Linux layouts."""
    if not ptr:
        return None
    raw = ctypes.string_at(ptr, 8)
    family = raw[1] if sys.platform in ("darwin", "ios") else struct.unpack("H", raw[:2])[0]
    if family != socket.AF_INET:
        return None
    return socket.inet_ntoa(raw[4:8])


def interfaces():
    """[(name, ip, mask)] for up, non-loopback IPv4 interfaces (via getifaddrs)."""
    out = []
    try:
        lib = ctypes.CDLL(ctypes.util.find_library("c") or None)
        head = ctypes.POINTER(_IfAddrs)()
        if lib.getifaddrs(ctypes.byref(head)) != 0:
            return out
        try:
            p = head
            while p:
                ifa = p.contents
                ip = _sockaddr_ipv4(ifa.ifa_addr)
                mask = _sockaddr_ipv4(ifa.ifa_netmask)
                up = ifa.ifa_flags & 0x1
                loop = ifa.ifa_flags & 0x8
                if ip and mask and up and not loop:
                    out.append((ifa.ifa_name.decode(errors="replace"), ip, mask))
                p = ifa.ifa_next
        finally:
            lib.freeifaddrs(head)
    except Exception as e:  # ctypes unavailable: fall back below
        log("getifaddrs failed:", e)
    return out


def primary_network():
    """Best guess of the Wi-Fi/LAN interface: dict(name, ip, mask, prefix, cidr, gateway)."""
    ifs = interfaces()

    def pick():
        for pref in ("en0", "wlan0", "eth0"):
            for n, ip, m in ifs:
                if n == pref:
                    return n, ip, m
        for n, ip, m in ifs:
            if n.startswith(("en", "wl", "eth")) and not ip.startswith("169.254."):
                return n, ip, m
        for n, ip, m in ifs:
            if not n.startswith(("utun", "pdp_ip", "ipsec", "llw", "awdl", "docker", "br-", "veth")):
                return n, ip, m
        return None

    chosen = pick()
    if not chosen:
        # Fallback: route lookup trick, assume /24.
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("192.0.2.1", 9))
            ip = s.getsockname()[0]
            s.close()
            chosen = ("?", ip, "255.255.255.0")
        except OSError:
            return None
    name, ip, mask = chosen
    a, m = ip2int(ip), ip2int(mask)
    prefix = bin(m).count("1")
    net = a & m
    return {"name": name, "ip": ip, "mask": mask, "prefix": prefix,
            "cidr": f"{int2ip(net)}/{prefix}", "gateway": int2ip(net | 1),
            "interfaces": [{"name": n, "ip": i, "mask": k} for n, i, k in ifs]}


def scan_targets(net) -> list:
    a, m = ip2int(net["ip"]), ip2int(net["mask"])
    if net["prefix"] < 24:  # clamp big subnets to the /24 around us
        m = 0xFFFFFF00
    base, size = a & m, (~m) & 0xFFFFFFFF
    return [int2ip(base | i) for i in range(1, size) if (base | i) != a]


# ============================================================================
# ICMP echo (unprivileged datagram socket on iOS/macOS; raw socket fallback)
# ============================================================================
class ICMP:
    MAGIC = b"NETKITPG"

    def __init__(self):
        self.token = secrets.token_bytes(4)
        self.ident = random.randint(1, 0xFFFF)
        self.sent = {}
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        except OSError:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        self.sock.setblocking(False)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    @staticmethod
    def _checksum(b: bytes) -> int:
        if len(b) % 2:
            b += b"\0"
        s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return ~s & 0xFFFF

    def send(self, ip: str, seq: int) -> bool:
        payload = self.MAGIC + self.token + b"\0" * 44
        hdr = struct.pack("!BBHHH", 8, 0, 0, self.ident, seq & 0xFFFF)
        pkt = hdr + payload
        pkt = struct.pack("!BBHHH", 8, 0, self._checksum(pkt), self.ident, seq & 0xFFFF) + payload
        try:
            self.sock.sendto(pkt, (ip, 0))
        except OSError:
            return False
        self.sent[(ip, seq & 0xFFFF)] = time.monotonic()
        return True

    def recv(self, deadline: float, stop_after: int = 1 << 30):
        """Yield (ip, seq, rtt_ms, ttl) for matching replies until deadline."""
        got = 0
        sel = selectors.DefaultSelector()
        sel.register(self.sock, selectors.EVENT_READ)
        try:
            while got < stop_after:
                rem = deadline - time.monotonic()
                if rem <= 0 or not sel.select(rem):
                    break
                while True:
                    try:
                        data, (src, _) = self.sock.recvfrom(2048)
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError:
                        return
                    now = time.monotonic()
                    off, ttl = 0, None
                    if len(data) >= 20 and data[0] >> 4 == 4:  # IP header present (Darwin, raw)
                        off, ttl = (data[0] & 0x0F) * 4, data[8]
                    if len(data) < off + 20 or data[off] != 0:  # echo reply only
                        continue
                    seq = struct.unpack("!H", data[off + 6:off + 8])[0]
                    body = data[off + 8:]
                    if body[:8] != self.MAGIC or body[8:12] != self.token:
                        continue
                    t0 = self.sent.pop((src, seq), None)
                    if t0 is None:
                        continue
                    got += 1
                    yield src, seq, (now - t0) * 1000, ttl
        finally:
            sel.close()


def icmp_sweep(targets, timeout=1.5) -> dict:
    try:
        s = ICMP()
    except OSError as e:
        log("ICMP unavailable:", e)
        return {}
    try:
        for i, ip in enumerate(targets):
            s.send(ip, i)
            if i % 32 == 31:
                time.sleep(0.002)
        out = {}
        for ip, _, ms, _ in s.recv(time.monotonic() + timeout):
            out.setdefault(ip, ms)
        return out
    finally:
        s.close()


# ============================================================================
# TCP connect probes, multiplexed with selectors
# ============================================================================
def tcp_probe(targets, timeout=0.7, batch=120) -> dict:
    """targets: [(ip, port)] -> {(ip, port): ('open'|'refused'|'timeout'|'error', ms)}."""
    res = {}
    for i in range(0, len(targets), batch):
        res.update(_probe_batch(targets[i:i + batch], timeout))
    return res


def _probe_batch(targets, timeout):
    res, pending = {}, {}
    sel = selectors.DefaultSelector()
    t0 = time.monotonic()
    for t in targets:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            res[t] = ("error", 0)
            continue
        s.setblocking(False)
        rc = s.connect_ex(t)
        ms = (time.monotonic() - t0) * 1000
        if rc == 0:
            res[t] = ("open", ms); s.close()
        elif rc in (errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY):
            pending[s] = t
            sel.register(s, selectors.EVENT_WRITE)
        elif rc == errno.ECONNREFUSED:
            res[t] = ("refused", ms); s.close()
        else:
            res[t] = ("error", ms); s.close()
    deadline = t0 + timeout
    while pending:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        for key, _ in sel.select(rem):
            s = key.fileobj
            t = pending.pop(s)
            sel.unregister(s)
            err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            ms = (time.monotonic() - t0) * 1000
            res[t] = ("open", ms) if err == 0 else ("refused", ms) if err == errno.ECONNREFUSED else ("error", ms)
            s.close()
    for s, t in pending.items():
        res[t] = ("timeout", None)
        s.close()
    sel.close()
    return res


# ============================================================================
# Name lookup: system reverse DNS, then unicast mDNS PTR straight to the host
# (works for Apple devices and Linux/avahi without the multicast entitlement)
# ============================================================================
def _dns_name(buf, off):
    labels, jumped, end = [], False, off
    for _ in range(64):
        n = buf[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            ptr = ((n & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end = off + 2
            jumped, off = True, ptr
            continue
        labels.append(buf[off + 1:off + 1 + n].decode(errors="replace"))
        off += 1 + n
    return ".".join(labels), (end if jumped else off)


def mdns_ptr(ip, timeout=0.8):
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    q = struct.pack("!HHHHHH", random.randint(0, 0xFFFF), 0, 1, 0, 0, 0)
    for part in rev.split("."):
        q += bytes([len(part)]) + part.encode()
    q += b"\0" + struct.pack("!HH", 12, 1)  # PTR, IN
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, (ip, 5353))
        data, _ = s.recvfrom(1500)
        qd, an = struct.unpack("!HH", data[4:8])
        off = 12
        for _ in range(qd):
            _, off = _dns_name(data, off)
            off += 4
        for _ in range(an):
            _, off = _dns_name(data, off)
            rtype, _, _, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            if rtype == 12:
                name, _ = _dns_name(data, off)
                return name.rstrip(".").removesuffix(".local")
            off += rdlen
    except (OSError, IndexError, struct.error):
        return None
    finally:
        s.close()
    return None


def lookup_name(ip):
    name = mdns_ptr(ip)
    if name:
        return name
    try:
        socket.setdefaulttimeout(1.5)
        n = socket.gethostbyaddr(ip)[0]
        return None if n == ip else n
    except OSError:
        return None
    finally:
        socket.setdefaulttimeout(None)


# ============================================================================
# Background jobs: scan and ping
# ============================================================================
class Scanner:
    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        self.running = False
        self.phase = ""
        self.progress = 0.0
        self.devices = {}
        self.net = None
        self.started = None
        self.elapsed = 0.0
        self.cancel = False

    def snapshot(self):
        with self.lock:
            devs = sorted(self.devices.values(), key=lambda d: ip2int(d["ip"]))
            return {"running": self.running, "phase": self.phase, "progress": round(self.progress, 3),
                    "net": self.net, "elapsed": round(self.elapsed, 1), "devices": devs}

    def _mark(this, ip, **kw):
        with this.lock:
            d = this.devices.setdefault(ip, {"ip": ip, "name": None, "ping": None, "ports": [],
                                             "self": False, "gateway": False})
            for k, v in kw.items():
                if k == "port":
                    if v not in d["ports"]:
                        d["ports"].append(v)
                        d["ports"].sort()
                else:
                    d[k] = v

    def start(self):
        with self.lock:
            if self.running:
                return
        self.reset()
        self.running = True
        self.started = time.monotonic()
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self):
        self.cancel = True

    def _run(self):
        try:
            net = primary_network()
            if not net:
                self.phase = "No IPv4 network - join Wi-Fi first"
                return
            self.net = net
            targets = scan_targets(net)

            self.phase = f"Pinging {len(targets)} addresses..."
            for ip, ms in icmp_sweep(targets).items():
                self._mark(ip, ping=round(ms, 1))
            self.progress = 0.2
            if self.cancel:
                return

            # Quick TCP liveness probe for hosts that drop ICMP.
            self.phase = "Probing hosts that ignore ping..."
            silent = [ip for ip in targets if ip not in self.devices]
            probes = [(ip, p) for ip in silent for p in QUICK_PORTS]
            for i in range(0, len(probes), 240):
                if self.cancel:
                    return
                for (ip, port), (state, _) in tcp_probe(probes[i:i + 240], 0.6).items():
                    if state in ("open", "refused"):
                        self._mark(ip, **({"port": port} if state == "open" else {}))
                self.progress = 0.2 + 0.35 * min(1, (i + 240) / max(1, len(probes)))

            # Full port probe on live hosts only.
            live = list(self.devices.keys())
            self.phase = f"Checking ports on {len(live)} devices..."
            probes = [(ip, p) for ip in live for p in SCAN_PORTS]
            for i in range(0, len(probes), 240):
                if self.cancel:
                    return
                for (ip, port), (state, _) in tcp_probe(probes[i:i + 240], 0.8).items():
                    if state == "open":
                        self._mark(ip, port=port)
                self.progress = 0.55 + 0.3 * min(1, (i + 240) / max(1, len(probes)))

            self._mark(net["ip"], self=True, name="This iPhone")
            if net["gateway"] in self.devices:
                self._mark(net["gateway"], gateway=True)

            self.phase = "Looking up names..."
            todo = [ip for ip, d in self.devices.items() if not d["name"]]
            with ThreadPoolExecutor(max_workers=24) as ex:
                for ip, name in zip(todo, ex.map(lookup_name, todo)):
                    if name:
                        self._mark(ip, name=name)
            self.progress = 1.0
            self.phase = f"{len(self.devices)} devices on {net['cidr']}"
        except Exception as e:  # surface errors in the UI
            self.phase = f"Scan error: {e}"
            log("scan error:", repr(e))
        finally:
            if self.cancel:
                self.phase = "Stopped"
            self.elapsed = time.monotonic() - (self.started or time.monotonic())
            self.running = False


class PingJob:
    def __init__(self, host, mode="icmp", port=0, count=4, interval=1.0):
        self.id = secrets.token_hex(4)
        self.host, self.mode, self.port = host, mode, int(port or 0)
        self.count = None if not count else int(count)
        self.interval = float(interval)
        self.lines, self.samples = [], []
        self.sent = self.recv = 0
        self.running, self.cancel = True, False
        threading.Thread(target=self._run, daemon=True).start()

    def _line(self, text, ok=True):
        self.lines.append({"t": text, "ok": ok})
        del self.lines[:-400]

    def snapshot(self):
        s = self.samples
        avg = sum(s) / len(s) if s else None
        jitter = (sum(abs(s[i] - s[i - 1]) for i in range(1, len(s))) / (len(s) - 1)) if len(s) > 1 else None
        r = lambda v: None if v is None else round(v, 1)
        return {"id": self.id, "host": self.host, "mode": self.mode, "port": self.port,
                "running": self.running, "lines": self.lines, "sent": self.sent, "recv": self.recv,
                "loss": round(100 * (self.sent - self.recv) / self.sent, 1) if self.sent else 0,
                "min": r(min(s) if s else None), "avg": r(avg), "max": r(max(s) if s else None),
                "jitter": r(jitter)}

    def _run(self):
        icmp = None
        try:
            ip = resolve(self.host)
            if not ip:
                self._line(f"Cannot resolve {self.host}", False)
                return
            label = "ICMP" if self.mode == "icmp" else f"TCP {self.port}"
            self._line(f"{label} {self.host}" + ("" if ip == self.host else f" ({ip})"))
            if self.mode == "icmp":
                icmp = ICMP()
            seq = 0
            while not self.cancel:
                t_start = time.monotonic()
                self.sent += 1
                if self.mode == "icmp":
                    reply = None
                    if icmp.send(ip, seq):
                        reply = next(icmp.recv(time.monotonic() + 1.0, 1), None)
                    if reply:
                        _, _, ms, ttl = reply
                        self.recv += 1
                        self.samples.append(ms)
                        self._line(f"seq={seq} ttl={ttl if ttl is not None else '?'} time={ms:.1f} ms")
                    else:
                        self._line(f"seq={seq} timeout", False)
                else:
                    state, ms = tcp_probe([(ip, self.port)], 2.0)[(ip, self.port)]
                    if state in ("open", "refused"):
                        self.recv += 1
                        self.samples.append(ms)
                        word = "open" if state == "open" else "closed (RST)"
                        self._line(f"port {self.port} {word}  time={ms:.1f} ms")
                    else:
                        self._line(f"port {self.port} {state}", False)
                seq += 1
                if self.count and self.sent >= self.count:
                    break
                wait = self.interval - (time.monotonic() - t_start)
                end = time.monotonic() + max(0, wait)
                while not self.cancel and time.monotonic() < end:
                    time.sleep(0.05)
            loss = 100 * (self.sent - self.recv) / self.sent if self.sent else 0
            self._line(f"{self.sent} sent, {self.recv} received, {loss:.0f}% loss", self.recv > 0)
        except Exception as e:
            self._line(f"error: {e}", False)
        finally:
            if icmp:
                icmp.close()
            self.running = False


# ============================================================================
# Minimal MQTT 3.1.1 client (QoS 0 subscribe/publish, keepalive, reconnect)
# ============================================================================
class MQTT:
    def __init__(self):
        self.lock = threading.Lock()
        self.sock = None
        self.cfg = None
        self.want = False
        self.connected = False
        self.status = "Disconnected"
        self.subs = []
        self.feed = []
        self.latest = {}
        self.seq = 0
        self.received = 0
        self.paused = False
        self.pid = 1
        self.thread = None

    # -- encoding ------------------------------------------------------------
    @staticmethod
    def _rl(n):
        out = bytearray()
        while True:
            b = n % 128
            n //= 128
            out.append(b | 0x80 if n else b)
            if not n:
                return bytes(out)

    @staticmethod
    def _s(x):
        b = x.encode() if isinstance(x, str) else x
        return struct.pack("!H", len(b)) + b

    def _pkt(self, h, body):
        return bytes([h]) + self._rl(len(body)) + body

    def _next_pid(self):
        self.pid = self.pid % 65535 + 1
        return self.pid

    def _send(self, data):
        with self.lock:
            if self.sock:
                self.sock.sendall(data)

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("broker closed the connection")
            buf += chunk
        return buf

    def _read_packet(self):
        h = self._recv_exact(1)[0]
        mult, length = 1, 0
        while True:
            b = self._recv_exact(1)[0]
            length += (b & 0x7F) * mult
            if not b & 0x80:
                break
            mult *= 128
        return h, self._recv_exact(length) if length else b""

    # -- public API ----------------------------------------------------------
    def connect(self, cfg):
        self.disconnect()
        self.cfg = cfg
        self.want = True
        self.paused = False
        self.subs = [t for t in cfg.get("topics", []) if t]
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def disconnect(self):
        self.want = False
        with self.lock:
            if self.sock:
                try:
                    self.sock.sendall(b"\xe0\x00")
                    self.sock.close()
                except OSError:
                    pass
                self.sock = None
        self.connected = False
        self.status = "Disconnected"

    def subscribe(self, topic):
        if topic and topic not in self.subs:
            self.subs.append(topic)
        if self.connected:
            body = struct.pack("!H", self._next_pid()) + self._s(topic) + b"\x00"
            self._send(self._pkt(0x82, body))

    def unsubscribe(self, topic):
        if topic in self.subs:
            self.subs.remove(topic)
        if self.connected:
            self._send(self._pkt(0xA2, struct.pack("!H", self._next_pid()) + self._s(topic)))

    def publish(self, topic, payload, retain=False):
        if not self.connected:
            raise RuntimeError("not connected")
        self._send(self._pkt(0x30 | (1 if retain else 0), self._s(topic) + payload.encode()))

    def clear(self):
        self.feed, self.latest, self.received = [], {}, 0

    def snapshot(self, since=0):
        feed = [m for m in self.feed if m["s"] > since]
        return {"connected": self.connected, "status": self.status, "subs": self.subs,
                "paused": self.paused, "received": self.received, "seq": self.seq,
                "latest": sorted(self.latest.values(), key=lambda m: m["topic"]),
                "feed": feed[-200:]}

    # -- connection loop -----------------------------------------------------
    def _loop(self):
        backoff = 1
        while self.want:
            try:
                self._session()
                backoff = 1
            except Exception as e:
                self.connected = False
                if self.want:
                    self.status = f"Reconnecting in {backoff}s ({e})"
                    log("mqtt:", e)
            with self.lock:
                if self.sock:
                    try:
                        self.sock.close()
                    except OSError:
                        pass
                    self.sock = None
            end = time.monotonic() + backoff
            while self.want and time.monotonic() < end:
                time.sleep(0.2)
            backoff = min(backoff * 2, 30)

    def _session(self):
        c = self.cfg
        host, port = c["host"], int(c.get("port") or 1883)
        self.status = f"Connecting to {host}:{port}..."
        raw = socket.create_connection((host, port), timeout=8)
        if c.get("tls"):
            ctx = ssl.create_default_context()
            if c.get("insecure"):
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=host)
        with self.lock:
            self.sock = raw

        keepalive = 30
        flags = 0x02
        payload = self._s("netkit-" + secrets.token_hex(4))
        if c.get("username"):
            flags |= 0x80
            payload += self._s(c["username"])
            if c.get("password"):
                flags |= 0x40
                payload += self._s(c["password"])
        body = self._s("MQTT") + bytes([4, flags]) + struct.pack("!H", keepalive) + payload
        self._send(self._pkt(0x10, body))

        h, data = self._read_packet()
        if h >> 4 != 2:
            raise ConnectionError("no CONNACK")
        rc = data[1]
        if rc != 0:
            reasons = {1: "bad protocol", 2: "client id rejected", 3: "server unavailable",
                       4: "bad username/password", 5: "not authorized"}
            self.want = False
            raise ConnectionError(f"broker refused: {reasons.get(rc, rc)}")
        self.connected = True
        self.status = f"Connected to {host}:{port}"
        for t in list(self.subs):
            body = struct.pack("!H", self._next_pid()) + self._s(t) + b"\x00"
            self._send(self._pkt(0x82, body))

        raw.settimeout(1.0)
        last_ping = time.monotonic()
        while self.want:
            if time.monotonic() - last_ping > keepalive / 2:
                self._send(b"\xc0\x00")
                last_ping = time.monotonic()
            try:
                h, data = self._read_packet()
            except (socket.timeout, TimeoutError):
                continue
            except ssl.SSLWantReadError:
                continue
            ptype = h >> 4
            if ptype == 3:
                self._on_publish(h, data)
            elif ptype == 6:  # PUBREL (QoS 2) -> PUBCOMP
                self._send(b"\x70\x02" + data[:2])

    def _on_publish(self, h, data):
        qos, retain = (h >> 1) & 3, bool(h & 1)
        tlen = struct.unpack("!H", data[:2])[0]
        topic = data[2:2 + tlen].decode(errors="replace")
        off = 2 + tlen
        if qos:
            pid = data[off:off + 2]
            off += 2
            self._send((b"\x40\x02" if qos == 1 else b"\x50\x02") + pid)
        payload = data[off:]
        try:
            text = payload.decode()
        except UnicodeDecodeError:
            text = payload[:48].hex(" ") + (" ..." if len(payload) > 48 else "")
        if len(text) > 2000:
            text = text[:2000] + " ..."
        self.seq += 1
        self.received += 1
        m = {"s": self.seq, "topic": topic, "payload": text, "bytes": len(payload),
             "retain": retain, "ts": time.time()}
        self.latest[topic] = m
        if not self.paused:
            self.feed.append(m)
            del self.feed[:-1000]


# ============================================================================
# SSH jobs via a-Shell's own `ssh` (key-based login), streamed live
# ============================================================================
# The remote side runs a small sh wrapper that:
#   * runs the command in its own process group, line-buffered when stdbuf exists
#   * kills that group when the session's stdin reports EOF  (our Stop button)
#   * kills it when the time limit passes
# The wrapper travels base64-encoded, so the local command line needs only one
# level of simple quoting whatever the user typed.
SSH_LOCK = threading.RLock()  # a-Shell runs one foreground command at a time
_SSH_FLAVOR = None


def ssh_flavor():
    """'openssh' (a-Shell's newer stock client) or 'legacy' (libssh2 client: only -p/-q)."""
    global _SSH_FLAVOR
    if _SSH_FLAVOR is None:
        path = os.path.join(HERE, ".ssh_ver.txt")
        try:
            with SSH_LOCK:
                os.system(f"ssh -V > {_shq(path)} 2>&1")
            text = open(path, errors="replace").read()
        except Exception:
            text = ""
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        _SSH_FLAVOR = "openssh" if "OpenSSH" in text else "legacy"
        log("ssh client:", _SSH_FLAVOR, "|", text.strip().splitlines()[0][:80] if text.strip() else "?")
    return _SSH_FLAVOR


def ssh_options(batch):
    """Extra options for OpenSSH; none for the legacy client (it rejects them)."""
    if ssh_flavor() != "openssh":
        return []
    kd = key_dir()
    opts = ["-o", "StrictHostKeyChecking=accept-new",
            "-o", "UserKnownHostsFile=" + os.path.join(kd, "known_hosts"),
            "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "LogLevel=ERROR"]
    if batch:
        opts += ["-o", "BatchMode=yes"]  # never wait on a hidden password prompt
    else:
        opts += ["-o", "NumberOfPasswordPrompts=1"]  # an empty Return cancels cleanly
    for k in list_keys()["keys"][:4]:
        opts += ["-i", os.path.join(kd, k["name"])]
    return opts

REMOTE_WRAPPER = r"""rm -f "$0"
NK_MAX=__MAX__
NK_WATCH=__WATCH__
NK_CMD=$(cat <<'__EOF__'
__CMD__
__EOF__
)
nk_kill() {  # kill a process and all its descendants (no job control needed)
  for nk_c in $(pgrep -P "$1" 2>/dev/null); do nk_kill "$nk_c"; done
  kill -TERM "$1" 2>/dev/null
}
NK_SB=""
if command -v stdbuf >/dev/null 2>&1; then NK_SB="stdbuf -oL -eL"; fi
exec 3<&0
$NK_SB sh -c "$NK_CMD" </dev/null 2>&1 &
NK_P=$!
NK_W=""
if [ "$NK_WATCH" = 1 ]; then
  ( read -r _ <&3; nk_kill "$NK_P" ) &
  NK_W=$!
fi
( sleep "$NK_MAX" & wait $!; echo "[netkit] time limit reached (${NK_MAX}s), stopping"; nk_kill "$NK_P" ) &
NK_T=$!
trap 'nk_kill "$NK_P"; [ -n "$NK_W" ] && nk_kill "$NK_W"; nk_kill "$NK_T"; printf '"'"'__NK_RC__=143\n'"'"'; exit 143' TERM HUP INT
exec 3<&-
wait "$NK_P"
NK_RC=$?
[ -n "$NK_W" ] && nk_kill "$NK_W"
nk_kill "$NK_T"
printf '__NK_RC__=%s\n' "$NK_RC"
exit "$NK_RC"
"""


def _shq(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def build_ssh_command(host, command, max_seconds, watch, out_path, in_path=None, job_id=None, batch=True):
    import base64
    delim = "NK_EOF_" + secrets.token_hex(4)
    script = (REMOTE_WRAPPER.replace("__MAX__", str(int(max_seconds)))
              .replace("__WATCH__", "1" if watch else "0")
              .replace("__EOF__", delim)
              .replace("__CMD__", command))
    b64 = base64.b64encode(script.encode()).decode()
    remote_tmp = f"/tmp/.netkit_{job_id or secrets.token_hex(4)}.sh"
    remote = f"echo {b64} | base64 -d > {remote_tmp} && exec sh {remote_tmp}"
    target = f"{host['user']}@{host['host']}" if host.get("user") else host["host"]
    parts = ["ssh"]
    port = int(host.get("port") or 22)
    if port != 22:
        parts += ["-p", str(port)]
    parts += [_shq(o) if " " in o else o for o in ssh_options(batch)]
    parts += [target, _shq(remote)]
    cmd = " ".join(parts)
    if in_path:
        cmd += f" < {_shq(in_path)}"
    return cmd + f" > {_shq(out_path)} 2>&1"


def _ssh_prefix(host):
    target = f"{host['user']}@{host['host']}" if host.get("user") else host["host"]
    port = int(host.get("port") or 22)
    opts = " ".join(_shq(o) if " " in o else o for o in ssh_options(True))
    return "ssh " + (f"-p {port} " if port != 22 else "") + (opts + " " if opts else "") + target


AUTH_PROMPTS = [  # messages a-Shell's ssh prints just before waiting on the terminal
    ("Trying with key + passphrase", "key_passphrase"),
    ("Please enter another passphrase", "key_passphrase"),
    ("Trying password authentication", "password"),
]
AUTH_NOISE = ("Authentication with", "Key authentification failed", "Trying ", "Please enter",
              "No keys found", "Permanently added", "The authenticity of host")


class SSHJob:
    def __init__(self, host, command, live, kind="cmd"):
        self.id = secrets.token_hex(4)
        self.kind = kind
        self.host, self.command, self.live = host, command, bool(live)
        self.max_seconds = 1800 if self.live else 60
        self.state = "queued"
        self.exit = None
        self.started = None
        self.ended = None
        self.cancel = False          # user pressed Stop
        self.out_path = os.path.join(HERE, f".ssh_out_{self.id}.txt")
        self.fifo = os.path.join(HERE, f".ssh_in_{self.id}")
        self.buf = bytearray()
        self.writer_fd = None
        self.has_fifo = False
        self.stop_method = "pipe"
        self.flavor = _SSH_FLAVOR
        threading.Thread(target=self._run, daemon=True).start()

    # -- stdin pipe: Stop closes our end, the remote wrapper sees EOF ----------
    def _hold_pipe(self):
        """Keep the FIFO's write end open (retrying until ssh opens the read end)."""
        while self.state in ("queued", "running") and not self.cancel:
            try:
                self.writer_fd = os.open(self.fifo, os.O_WRONLY | os.O_NONBLOCK)
                return
            except OSError as e:
                if e.errno not in (errno.ENXIO, errno.ENOENT):
                    return
                time.sleep(0.05)

    def stop(self):
        """Stop a running job.

        1. Send a newline down the stdin pipe. The remote wrapper's `read` returns and
           kills the command. (a-Shell's libssh2 client forwards data but ignores a bare
           pipe hang-up, so closing alone is not enough.)
        2. If it is still running 3 s later, open a second SSH session and kill the
           wrapper by its job id; its TERM trap tears down the whole process tree.
        """
        if self.cancel:
            return
        self.cancel = True
        if self.writer_fd is not None:
            try:
                os.write(self.writer_fd, b"\n")
            except OSError:
                pass
        threading.Thread(target=self._stop_watchdog, daemon=True).start()

    def _stop_watchdog(self):
        end = time.monotonic() + 3
        while time.monotonic() < end:
            if self.state not in ("queued", "running"):
                return
            time.sleep(0.1)
        if self.state != "running" or self.prompt():
            return
        self.stop_method = "remote kill"
        pattern = "[.]netkit_" + self.id + "[.]sh"  # brackets stop pkill matching its own shell
        cmd = f"{_ssh_prefix(self.host)} {_shq('pkill -TERM -f ' + pattern)} > /dev/null 2>&1"
        try:
            os.system(cmd)
        except Exception as e:
            log("fallback stop failed:", e)
        self._close_pipe()

    def _close_pipe(self):
        fd, self.writer_fd = self.writer_fd, None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    def _run(self):
        try:
            with SSH_LOCK:
                if self.cancel:
                    self.state = "stopped"
                    return
                self.state = "running"
                self.started = time.monotonic()
                try:
                    os.mkfifo(self.fifo)
                    self.has_fifo = True
                    threading.Thread(target=self._hold_pipe, daemon=True).start()
                except (OSError, AttributeError):
                    self.has_fifo = False  # no Stop; time limit still applies
                open(self.out_path, "wb").close()
                self.flavor = ssh_flavor()
                cmd = build_ssh_command(self.host, self.command, self.max_seconds, self.has_fifo,
                                        self.out_path, self.fifo if self.has_fifo else None, self.id,
                                        batch=(self.kind != "setup"))
                rc = os.system(cmd)
                self.exit = rc >> 8 if rc and rc > 255 else rc
        except Exception as e:
            self.buf += f"\n[netkit] error: {e}\n".encode()
            self.exit = -1
        finally:
            self._drain()
            self._close_pipe()
            self.state = "stopped" if self.cancel else "done"
            self.ended = time.monotonic()
            for f in (self.out_path, self.fifo):
                try:
                    os.remove(f)
                except OSError:
                    pass

    def _drain(self):
        try:
            with open(self.out_path, "rb") as f:
                f.seek(len(self.buf))
                self.buf += f.read()
        except OSError:
            pass

    def prompt(self):
        """'password' / 'key_passphrase' while a-Shell's ssh waits on its terminal, else None."""
        if self.state != "running":
            return None
        if self.kind == "setup" and self.flavor == "openssh":
            # OpenSSH writes its password prompt only to the terminal; until the remote
            # side answers, assume it is waiting there.
            shown, _ = self._display()
            real = [ln for ln in shown.decode(errors="replace").splitlines()
                    if ln.strip() and not ln.startswith(("Warning:", "**"))]
            return None if real else "password"
        text = self.buf.decode(errors="replace")
        last, kind = -1, None
        for marker, k in AUTH_PROMPTS:
            i = text.rfind(marker)
            if i > last:
                last, kind = i, k
        if last < 0:
            return None
        after = [ln for ln in text[last:].splitlines()[1:] if ln.strip() and not ln.startswith(AUTH_NOISE)]
        return None if after else kind

    MARK = b"__NK_RC__="

    def _display(self):
        """(bytes to show, remote exit code or None). Strips/holds back the exit marker."""
        raw = bytes(self.buf)
        i = raw.find(self.MARK)
        if i >= 0:
            m = re.match(rb"(-?\d+)", raw[i + len(self.MARK):])
            return raw[:i], (int(m.group(1)) if m else None)
        for k in range(min(len(self.MARK), len(raw)), 0, -1):
            if raw.endswith(self.MARK[:k]):
                return raw[:-k], None
        return raw, None

    def exit_code(self):
        _, rc = self._display()
        if rc is not None:
            return rc
        if self.state in ("done", "stopped"):
            return self.exit if self.exit else 255  # never reached the remote side
        return None

    def hint(self):
        t = bytes(self.buf).decode(errors="replace")
        if "REMOTE HOST IDENTIFICATION HAS CHANGED" in t or ("Host key verification failed" in t and "accept-new" not in t
                                                             and "Are you sure" not in t):
            return "hostkey_changed"
        if "Host key verification failed" in t:
            return "hostkey_unknown"
        if "Permission denied (" in t or "Too many authentication failures" in t:
            return "auth"
        if "Connection refused" in t:
            return "refused"
        if "timed out" in t or "No route to host" in t or "Network is unreachable" in t:
            return "unreachable"
        if "Could not resolve hostname" in t:
            return "resolve"
        return None

    def summary(self):
        return {"id": self.id, "host_id": self.host.get("id"), "kind": self.kind, "state": self.state,
                "live": self.live, "command": self.command}

    def snapshot(self, since=0):
        if self.state == "running":
            self._drain()
        elapsed = ((self.ended or time.monotonic()) - self.started) if self.started else 0
        shown, _ = self._display()
        chunk = shown[since:]
        return {"id": self.id, "state": self.state, "exit": self.exit_code(), "live": self.live,
                "size": len(shown), "text": chunk.decode(errors="replace"), "hint": self.hint(),
                "flavor": self.flavor,
                "seconds": round(elapsed, 1), "can_stop": True, "pipe": self.writer_fd is not None,
                "stop_method": self.stop_method, "prompt": self.prompt(), "kind": self.kind,
                "host_id": self.host.get("id"), "command": self.command,
                "installed": self.kind == "setup" and b"NETKIT_KEY_INSTALLED" in self.buf,
                "max": self.max_seconds}



# ============================================================================
# SSH keys: generated in pure Python (ed25519, OpenSSH format) and stored where
# a-Shell's ssh looks for them: $SSH_HOME/.ssh or ~/Documents/.ssh
# ============================================================================
def key_dir():
    base = os.environ.get("NETKIT_SSH_DIR")
    if base:
        return base
    home = os.environ.get("SSH_HOME") or os.path.join(os.path.expanduser("~"), "Documents")
    return os.path.join(home, ".ssh")


_P = 2 ** 255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y):
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _I % _P
    return _P - x if x & 1 else x


_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = _xrecover(_BY)
_B = (_BX, _BY, 1, _BX * _BY % _P)


def _ed_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * 2 * _D * t2 % _P
    d = z1 * 2 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def ed25519_public_key(seed: bytes) -> bytes:
    import hashlib
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    Q, R = (0, 1, 1, 0), _B
    while a:
        if a & 1:
            Q = _ed_add(Q, R)
        R = _ed_add(R, R)
        a >>= 1
    zi = pow(Q[2], _P - 2, _P)
    x, y = Q[0] * zi % _P, Q[1] * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _sshstr(b):
    b = b.encode() if isinstance(b, str) else b
    return struct.pack("!I", len(b)) + b


def generate_ed25519(path, comment):
    """Write an unencrypted OpenSSH ed25519 key pair (path, path.pub)."""
    import base64
    seed = secrets.token_bytes(32)
    pub = ed25519_public_key(seed)
    pub_blob = _sshstr("ssh-ed25519") + _sshstr(pub)
    check = secrets.token_bytes(4)
    priv = check + check + _sshstr("ssh-ed25519") + _sshstr(pub) + _sshstr(seed + pub) + _sshstr(comment)
    pad = 1
    while len(priv) % 8:
        priv += bytes([pad]); pad += 1
    blob = (b"openssh-key-v1\0" + _sshstr("none") + _sshstr("none") + _sshstr(b"")
            + struct.pack("!I", 1) + _sshstr(pub_blob) + _sshstr(priv))
    b64 = base64.b64encode(blob).decode()
    pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70)) \
          + "\n-----END OPENSSH PRIVATE KEY-----\n"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(pem)
    with open(path + ".pub", "w") as f:
        f.write(f"ssh-ed25519 {base64.b64encode(pub_blob).decode()} {comment}\n")


def list_keys():
    import base64, hashlib
    d = key_dir()
    out = []
    try:
        names = sorted(os.listdir(d))
    except OSError:
        names = []
    for n in names:
        if not n.endswith(".pub") or not os.path.exists(os.path.join(d, n[:-4])):
            continue
        try:
            line = open(os.path.join(d, n)).read().strip()
            parts = line.split()
            fp = "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(parts[1])).digest()).decode().rstrip("=")
            out.append({"name": n[:-4], "type": parts[0], "comment": " ".join(parts[2:]), "pub": line, "fingerprint": fp})
        except (OSError, IndexError, ValueError):
            continue
    return {"dir": d, "keys": out}


def ensure_key():
    """Return the public key line to install, creating id_ed25519 if no key pair exists."""
    k = list_keys()["keys"]
    if not k:
        path = os.path.join(key_dir(), "id_ed25519")
        if os.path.exists(path):  # private key without .pub: don't clobber it
            path = os.path.join(key_dir(), "id_ed25519_netkit")
        generate_ed25519(path, "netkit@iphone")
        k = list_keys()["keys"]
    pref = [x for x in k if x["type"] == "ssh-ed25519"] or k
    return pref[0]["pub"]


def forget_host_key(host, port=22):
    """Remove plain-text known_hosts entries for host from both a-Shell locations."""
    names = {host, f"[{host}]:{port}"}
    removed = 0
    for f in {os.path.join(key_dir(), "known_hosts"),
              os.path.join(os.path.dirname(key_dir()), "known_hosts")}:
        try:
            lines = open(f).read().splitlines(True)
        except OSError:
            continue
        keep = [ln for ln in lines if not (ln.split() and set(ln.split()[0].split(",")) & names)]
        removed += len(lines) - len(keep)
        with open(f, "w") as fh:
            fh.writelines(keep)
    return removed


def install_key_command(pub_line):
    # pub_line is "type base64 comment": no single quotes, safe to embed
    return ("umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && "
            f"(grep -qxF '{pub_line}' ~/.ssh/authorized_keys || echo '{pub_line}' >> ~/.ssh/authorized_keys) && "
            "echo NETKIT_KEY_INSTALLED")


# ============================================================================
# Persistence
# ============================================================================
DEFAULT_DATA = {
    "hosts": [],
    "snippets": [
        {"name": "Uptime", "cmd": "uptime"},
        {"name": "Disk", "cmd": "df -h"},
        {"name": "Memory", "cmd": "free -h"},
        {"name": "Top", "cmd": "top -b -n 1 | head -20"},
        {"name": "Failed services", "cmd": "systemctl --failed --no-legend"},
        {"name": "GPU", "cmd": "nvidia-smi"},
        {"name": "MQTT live", "cmd": "mosquitto_sub -h localhost -t '#' -v", "live": True},
        {"name": "Follow logs", "cmd": "journalctl -f -n 20", "live": True},
    ],
    "mqtt": {"host": "", "port": 1883, "username": "", "password": "", "tls": False,
             "insecure": False, "topics": ["#"]},
    "recent": [],
}


def load_data():
    try:
        with open(DATA_FILE) as f:
            d = json.load(f)
        for k, v in DEFAULT_DATA.items():
            d.setdefault(k, v)
        return d
    except (OSError, ValueError):
        return json.loads(json.dumps(DEFAULT_DATA))


def save_data(d):
    tmp = DATA_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, indent=2)
    os.replace(tmp, DATA_FILE)


# ============================================================================
# HTTP API
# ============================================================================
class App:
    def __init__(self):
        self.token = secrets.token_urlsafe(16)
        self.scanner = Scanner()
        self.mqtt = MQTT()
        self.pings = {}
        self.ssh_jobs = {}
        self.data = load_data()
        self.dlock = threading.Lock()

    def update_data(self, fn):
        with self.dlock:
            fn(self.data)
            save_data(self.data)
            return self.data


def make_handler(app: App):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, body, ctype="application/json"):
            if not isinstance(body, (bytes, bytearray)):
                body = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _authed(self):
            # The token is embedded in the page; other web pages cannot read it,
            # and custom headers force a CORS preflight we never approve.
            if self.headers.get("X-Token") == app.token:
                return True
            self._send(403, {"error": "forbidden"})
            return False

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if not n:
                return {}
            return json.loads(self.rfile.read(min(n, 1 << 20)) or b"{}")

        def do_OPTIONS(self):
            self._send(403, {"error": "forbidden"})

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path in ("/favicon.ico", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"):
                self.send_response(204); self.send_header("Content-Length", "0"); self.end_headers(); return
            if u.path in ("/", "/index.html"):
                with open(UI_FILE, "rb") as f:
                    html = f.read().replace(b"__NETKIT_TOKEN__", app.token.encode())
                return self._send(200, html, "text/html; charset=utf-8")
            if not self._authed():
                return
            try:
                if u.path == "/api/info":
                    return self._send(200, {"net": primary_network(), "data": app.data})
                if u.path == "/api/scan":
                    return self._send(200, app.scanner.snapshot())
                if u.path == "/api/ping":
                    j = app.pings.get(q.get("id", ""))
                    return self._send(200, j.snapshot() if j else {"error": "no such job"})
                if u.path == "/api/ssh/jobs":
                    return self._send(200, {"jobs": [j.summary() for j in app.ssh_jobs.values()]})
                if u.path == "/api/keys":
                    return self._send(200, dict(list_keys(), client=_SSH_FLAVOR))
                if u.path == "/api/ssh/job":
                    j = app.ssh_jobs.get(q.get("id", ""))
                    return self._send(200, j.snapshot(int(q.get("since", 0))) if j else {"error": "no such job"})
                if u.path == "/api/mqtt":
                    return self._send(200, app.mqtt.snapshot(int(q.get("since", 0))))
                self._send(404, {"error": "not found"})
            except Exception as e:
                log("GET error", u.path, repr(e))
                self._send(500, {"error": str(e)})

        def do_POST(self):
            u = urlparse(self.path)
            if not self._authed():
                return
            try:
                b = self._body()
                p = u.path
                if p == "/api/scan/start":
                    app.scanner.start(); return self._send(200, {"ok": True})
                if p == "/api/scan/stop":
                    app.scanner.stop(); return self._send(200, {"ok": True})
                if p == "/api/ping/start":
                    for j in app.pings.values():
                        j.cancel = True
                    job = PingJob(b["host"], b.get("mode", "icmp"), b.get("port", 0),
                                  b.get("count", 4), b.get("interval", 1.0))
                    app.pings = {job.id: job}
                    host = b["host"].strip()
                    app.update_data(lambda d: d.update(recent=([host] + [h for h in d["recent"] if h != host])[:8]))
                    return self._send(200, {"id": job.id})
                if p == "/api/ping/stop":
                    for j in app.pings.values():
                        j.cancel = True
                    return self._send(200, {"ok": True})
                if p == "/api/probe":
                    ip = resolve(b["host"])
                    if not ip:
                        return self._send(200, {"error": "cannot resolve"})
                    ports = [int(x) for x in b.get("ports", [])][:200]
                    r = tcp_probe([(ip, pt) for pt in ports], float(b.get("timeout", 1.5)))
                    res = [{"port": pt, "state": r[(ip, pt)][0], "service": SERVICES.get(pt, "")} for pt in ports]
                    return self._send(200, {"ip": ip, "results": res})
                if p == "/api/mqtt/connect":
                    cfg = {k: b.get(k) for k in ("host", "port", "username", "password", "tls", "insecure", "topics")}
                    app.update_data(lambda d: d.update(mqtt=cfg))
                    app.mqtt.connect(cfg); return self._send(200, {"ok": True})
                if p == "/api/mqtt/disconnect":
                    app.mqtt.disconnect(); return self._send(200, {"ok": True})
                if p == "/api/mqtt/subscribe":
                    app.mqtt.subscribe(b["topic"].strip())
                    app.update_data(lambda d: d["mqtt"].update(topics=list(app.mqtt.subs)))
                    return self._send(200, {"ok": True})
                if p == "/api/mqtt/unsubscribe":
                    app.mqtt.unsubscribe(b["topic"])
                    app.update_data(lambda d: d["mqtt"].update(topics=list(app.mqtt.subs)))
                    return self._send(200, {"ok": True})
                if p == "/api/mqtt/publish":
                    app.mqtt.publish(b["topic"], b.get("payload", ""), bool(b.get("retain")))
                    return self._send(200, {"ok": True})
                if p == "/api/mqtt/pause":
                    app.mqtt.paused = bool(b.get("paused")); return self._send(200, {"ok": True})
                if p == "/api/mqtt/clear":
                    app.mqtt.clear(); return self._send(200, {"ok": True})
                if p == "/api/hosts/save":
                    h = {k: b.get(k) for k in ("id", "label", "host", "port", "user", "group")}
                    old = next((x for x in app.data["hosts"] if x["id"] == h.get("id")), {})
                    same = old and old.get("host") == h.get("host") and old.get("user") == h.get("user")
                    h["key"] = bool(old.get("key")) and bool(same)
                    h["id"] = h.get("id") or secrets.token_hex(4)
                    h["port"] = int(h.get("port") or 22)

                    def up(d):
                        d["hosts"] = [x for x in d["hosts"] if x["id"] != h["id"]] + [h]
                    return self._send(200, app.update_data(up))
                if p == "/api/hosts/delete":
                    return self._send(200, app.update_data(
                        lambda d: d.update(hosts=[x for x in d["hosts"] if x["id"] != b["id"]])))
                if p == "/api/snippets/save":
                    snips = [{"name": s["name"], "cmd": s["cmd"], "live": bool(s.get("live"))}
                             for s in b.get("snippets", []) if s.get("name")]
                    return self._send(200, app.update_data(lambda d: d.update(snippets=snips)))
                if p == "/api/ssh/start":
                    host = next((x for x in app.data["hosts"] if x["id"] == b.get("id")), None)
                    if not host:
                        return self._send(200, {"error": "unknown host"})
                    job = SSHJob(host, b["cmd"], b.get("live"))
                    app.ssh_jobs[job.id] = job
                    for k in list(app.ssh_jobs)[:-20]:
                        app.ssh_jobs.pop(k, None)
                    return self._send(200, {"job": job.id})
                if p == "/api/keys/generate":
                    ensure_key()
                    return self._send(200, list_keys())
                if p == "/api/ssh/setupkey":
                    host = next((x for x in app.data["hosts"] if x["id"] == b.get("id")), None)
                    if not host:
                        return self._send(200, {"error": "unknown host"})
                    pub = ensure_key()
                    job = SSHJob(host, install_key_command(pub), False, kind="setup")
                    app.ssh_jobs[job.id] = job

                    def mark_when_done(job=job, hid=host["id"]):
                        while job.state in ("queued", "running"):
                            time.sleep(0.3)
                        if b"NETKIT_KEY_INSTALLED" in job.buf:
                            app.update_data(lambda d: [h.update(key=True) for h in d["hosts"] if h["id"] == hid])
                    threading.Thread(target=mark_when_done, daemon=True).start()
                    return self._send(200, {"job": job.id})
                if p == "/api/ssh/forget_hostkey":
                    host = next((x for x in app.data["hosts"] if x["id"] == b.get("id")), None)
                    if not host:
                        return self._send(200, {"error": "unknown host"})
                    return self._send(200, {"removed": forget_host_key(host["host"], int(host.get("port") or 22))})
                if p == "/api/ssh/stop":
                    j = app.ssh_jobs.get(b.get("job", ""))
                    if j:
                        j.stop()
                        if j.state == "queued":
                            j.state = "stopped"
                    return self._send(200, {"ok": True})
                self._send(404, {"error": "not found"})
            except Exception as e:
                log("POST error", u.path, repr(e))
                self._send(500, {"error": str(e)})

    return H


def open_browser(url):
    """Open the dashboard inside a-Shell (stays foreground) or fall back to a normal browser."""
    if os.environ.get("NETKIT_NO_BROWSER"):
        return
    if sys.platform in ("darwin", "ios") and os.path.isdir(os.path.expanduser("~/Documents")) \
            and hasattr(os, "system"):
        if os.system(f"internalbrowser {url}") == 0:
            return
    try:
        import webbrowser
        webbrowser.open(url)
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()

    for f in os.listdir(HERE):  # leftovers from a previous crash
        if f.startswith((".ssh_out_", ".ssh_in_")):
            try:
                os.remove(os.path.join(HERE, f))
            except OSError:
                pass
    app = App()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(app))
    srv.daemon_threads = True
    url = f"http://127.0.0.1:{args.port}/"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    net = primary_network()
    log(f"NetKit running at {url}")
    log("Network:", f"{net['ip']} ({net['cidr']}) on {net['name']}" if net else "none")
    log("Keep a-Shell open while using the dashboard. Ctrl-C to stop.")
    if not args.no_browser:
        open_browser(url)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log("stopping")
        app.mqtt.disconnect()
        srv.shutdown()


if __name__ == "__main__":
    main()
