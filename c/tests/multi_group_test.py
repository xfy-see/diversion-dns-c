#!/usr/bin/env python3
"""Loopback black-box tests for multi-group routing, filter_aaaa, fault isolation, and per-group flush.

Never compiles C, modifies system DNS, or writes kernel nft state. Only uses
loopback sockets and documentation IP ranges allowed by scripts/privacy_scan.py.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import errno
import hashlib
import ipaddress
import json
from pathlib import Path
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import traceback


def wire_name(name: str) -> bytes:
    labels = name.rstrip(".").split(".")
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\0"


def build_query(name: str, qtype: int = 1, ident: int = 100) -> bytes:
    return struct.pack("!6H", ident, 0x0100, 1, 0, 0, 0) + wire_name(name) + struct.pack("!HH", qtype, 1)


def read_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels, end = [], None
    for _ in range(256):
        size = packet[offset]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = offset + 2
            offset = ((size & 63) << 8) | packet[offset + 1]
            continue
        offset += 1
        if not size:
            return ".".join(labels), end if end is not None else offset
        labels.append(packet[offset:offset + size].decode("ascii"))
        offset += size
    raise ValueError("DNS name too long")


def parse_question(packet: bytes) -> tuple[str, int, int, int]:
    name, offset = read_name(packet, 12)
    qtype, qclass = struct.unpack_from("!HH", packet, offset)
    return name, qtype, qclass, offset + 4


def decode_response(packet: bytes) -> dict:
    _, flags, _, an, ns, ar = struct.unpack_from("!6H", packet)
    _, _, _, offset = parse_question(packet)
    addresses = []
    ttls = []
    has_ipv6hint = False
    for index in range(an + ns + ar):
        _, offset = read_name(packet, offset)
        typ, cls, ttl, length = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        data = packet[offset:offset + length]
        if index < an and cls == 1:
            ttls.append(ttl)
            if typ in (1, 28):
                addresses.append(str(ipaddress.ip_address(data)))
            elif typ in (64, 65) and len(data) >= 7 and data[2] == 0:
                pos = 3
                while pos + 4 <= len(data):
                    key, plen = struct.unpack_from("!HH", data, pos)
                    pos += 4
                    if key == 6 and plen >= 16:
                        has_ipv6hint = True
                    pos += plen
        offset += length
    return {"rcode": flags & 15, "answers": an, "addresses": addresses, "ttls": ttls, "has_ipv6hint": has_ipv6hint}


def unused_tcp_udp_port() -> int:
    for _ in range(64):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp, \
             socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            try:
                udp.bind(("127.0.0.1", port))
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE:
                    continue
                raise
            return port
    raise RuntimeError("cannot reserve loopback TCP+UDP port")


class GroupUpstream:
    def __init__(self, tag: str, ipv4: str, ipv6: str = "2001:db8::1"):
        self.tag = tag
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.ttl = 60
        self.rcode = 0
        self.nodata = False
        self.silent = False
        self.lock = threading.Lock()
        self.queries: list[tuple[str, int]] = []
        self.holds: dict[str, dict] = {}
        self.drops: dict[str, int] = {}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.05)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, name=f"up-{tag}", daemon=True)
        self.thread.start()

    def count(self, name: str | None = None, qtype: int | None = None) -> int:
        with self.lock:
            return sum((name is None or n == name) and (qtype is None or t == qtype) for n, t in self.queries)

    def reset_counts(self) -> None:
        with self.lock:
            self.queries.clear()

    def set_answer(self, ipv4: str | None = None, silent: bool | None = None,
                   ttl: int | None = None, rcode: int | None = None, nodata: bool | None = None) -> None:
        with self.lock:
            if ipv4 is not None:
                self.ipv4 = ipv4
            if silent is not None:
                self.silent = silent
            if ttl is not None:
                self.ttl = ttl
            if rcode is not None:
                self.rcode = rcode
            if nodata is not None:
                self.nodata = nodata

    def arm_hold(self, name: str, reply_ipv4: str, reply_ttl: int = 60) -> tuple[threading.Event, threading.Event]:
        sent = threading.Event()
        release = threading.Event()
        with self.lock:
            self.holds[name.lower()] = {
                "sent": sent,
                "release": release,
                "ipv4": reply_ipv4,
                "ttl": reply_ttl,
                "armed": True,
            }
        return sent, release

    def arm_drop_first(self, name: str, count: int = 1) -> None:
        with self.lock:
            self.drops[name.lower()] = count

    def _send_reply(self, data: bytes, peer, name: str, qtype: int, qclass: int, end: int,
                    addr_v4: str, addr_v6: str, ttl: int, rcode: int, nodata: bool) -> None:
        if rcode != 0:
            resp = data[:2] + struct.pack("!5H", 0x8180 | (rcode & 15), 1, 0, 0, 0) + data[12:end]
        elif nodata:
            resp = data[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 0) + data[12:end]
        elif qtype == 12:
            ptr = wire_name("nas.lan")
            body = b"\xc0\x0c" + struct.pack("!HHIH", 12, qclass, ttl, len(ptr)) + ptr
            resp = data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + data[12:end] + body
        elif qtype in (64, 65):
            hint = ipaddress.ip_address("2001:db8::99").packed
            svc = struct.pack("!HBHH", 1, 0, 6, len(hint)) + hint
            body = b"\xc0\x0c" + struct.pack("!HHIH", qtype, qclass, ttl, len(svc)) + svc
            resp = data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + data[12:end] + body
        else:
            addr = addr_v6 if qtype == 28 else addr_v4
            packed = ipaddress.ip_address(addr).packed
            body = b"\xc0\x0c" + struct.pack("!HHIH", qtype, qclass, ttl, len(packed)) + packed
            resp = data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + data[12:end] + body
        with contextlib.suppress(OSError):
            self.sock.sendto(resp, peer)

    def _delayed_reply(self, hold: dict, data: bytes, peer, name: str, qtype: int, qclass: int, end: int,
                       addr_v6: str) -> None:
        hold["release"].wait(timeout=6.0)
        if not self.stop.is_set():
            self._send_reply(data, peer, name, qtype, qclass, end, hold["ipv4"], addr_v6, hold["ttl"], 0, False)

    def _serve(self) -> None:
        while not self.stop.is_set():
            try:
                data, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                name, qtype, qclass, end = parse_question(data)
            except (ValueError, IndexError, struct.error):
                continue
            hold = None
            with self.lock:
                self.queries.append((name, qtype))
                if self.silent:
                    continue
                drop_left = self.drops.get(name.lower(), 0)
                if drop_left > 0:
                    if drop_left == 1:
                        self.drops.pop(name.lower(), None)
                    else:
                        self.drops[name.lower()] = drop_left - 1
                    continue
                h = self.holds.get(name.lower())
                if h and h["armed"]:
                    h["armed"] = False
                    hold = h
                addr_v4, addr_v6 = self.ipv4, self.ipv6
                ttl, rcode, nodata = self.ttl, self.rcode, self.nodata
            if hold is not None:
                hold["sent"].set()
                threading.Thread(
                    target=self._delayed_reply,
                    args=(hold, data, peer, name, qtype, qclass, end, addr_v6),
                    daemon=True,
                ).start()
                continue
            self._send_reply(data, peer, name, qtype, qclass, end, addr_v4, addr_v6, ttl, rcode, nodata)

    def close(self) -> None:
        self.stop.set()
        with self.lock:
            for h in self.holds.values():
                h["release"].set()
        self.thread.join(2)
        self.sock.close()


def dns_udp(port: int, name: str, qtype: int = 1, ident: int = 100, timeout: float = 6.0) -> tuple[dict, float]:
    pkt = build_query(name, qtype, ident)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        t0 = time.monotonic()
        sock.sendto(pkt, ("127.0.0.1", port))
        data = sock.recv(65535)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
    if data[:2] != pkt[:2]:
        raise AssertionError(f"mismatched transaction ID for {name}")
    return decode_response(data), elapsed_ms


def dns_tcp(port: int, name: str, qtype: int = 1, ident: int = 101, timeout: float = 6.0) -> dict:
    pkt = build_query(name, qtype, ident)
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!H", len(pkt)) + pkt)
        hdr = b""
        while len(hdr) < 2:
            chunk = sock.recv(2 - len(hdr))
            if not chunk:
                raise EOFError("short TCP header")
            hdr += chunk
        length = struct.unpack("!H", hdr)[0]
        body = b""
        while len(body) < length:
            chunk = sock.recv(length - len(body))
            if not chunk:
                raise EOFError("short TCP body")
            body += chunk
    if body[:2] != pkt[:2]:
        raise AssertionError(f"mismatched TCP ID for {name}")
    return decode_response(body)


class MultiGroupSuite:
    def __init__(self, binary: Path, output: Path):
        self.binary = binary.resolve()
        self.output = output.resolve()
        self.output.mkdir(parents=True, exist_ok=False)
        self.upstreams = {
            "cn": GroupUpstream("cn", "192.0.2.10", "2001:db8::10"),
            "foreign": GroupUpstream("foreign", "198.51.100.20", "2001:db8::20"),
            "jp": GroupUpstream("jp", "203.0.113.30", "2001:db8::30"),
            "us": GroupUpstream("us", "203.0.113.40", "2001:db8::40"),
            "nobrand": GroupUpstream("nobrand", "203.0.113.50", "2001:db8::50"),
        }

    def close(self) -> None:
        for up in self.upstreams.values():
            up.close()

    @staticmethod
    def require(cond: bool, message: str) -> None:
        if not cond:
            raise AssertionError(message)

    def write_rules(self, root: Path) -> dict[str, Path]:
        paths = {
            "cn": root / "cn.txt",
            "jp": root / "jp.txt",
            "us": root / "us.txt",
            "nobrand": root / "nobrand.txt",
        }
        paths["cn"].write_text("domain:cn\n")
        # gemini.cn deliberately overlaps CN to prove custom group > CN precedence.
        paths["jp"].write_text("domain:gemini.cn\ndomain:jp.example.test\n")
        paths["us"].write_text("domain:us.example.test\n")
        paths["nobrand"].write_text("domain:claude.example.test\n")
        return paths

    @contextlib.contextmanager
    def start_service(self, root: Path, port: int, us_port: int, sock_path: Path, stats_path: Path,
                      rules: dict[str, Path], queue_timeout_ms: int = 200, extra_conf: str = "",
                      conf_name: str = "config.conf"):
        conf = root / conf_name
        conf.write_text(
            f"listen_udp=127.0.0.1:{port}\n"
            f"listen_tcp=127.0.0.1:{port}\n"
            f"control_socket={sock_path}\n"
            f"cn_domain_file={rules['cn']}\n"
            f"cn_upstream=127.0.0.1:{self.upstreams['cn'].port}\n"
            f"foreign_upstream=127.0.0.1:{self.upstreams['foreign'].port}\n"
            f"group.jp.domain_file={rules['jp']}\n"
            f"group.jp.upstream=127.0.0.1:{self.upstreams['jp'].port}\n"
            f"group.jp.filter_aaaa=1\n"
            f"group.jp.workers=1\n"
            f"group.us.domain_file={rules['us']}\n"
            f"group.us.listen_udp=127.0.0.1:{us_port}\n"
            f"group.us.upstream=127.0.0.1:{self.upstreams['us'].port}\n"
            f"group.us.filter_aaaa=1\n"
            f"group.us.workers=1\n"
            f"group.nobrand.domain_file={rules['nobrand']}\n"
            f"group.nobrand.upstream=127.0.0.1:{self.upstreams['nobrand'].port}\n"
            f"group.nobrand.filter_aaaa=1\n"
            f"group.nobrand.workers=1\n"
            f"cache_size=256\n"
            f"cache_max_bytes=1048576\n"
            f"cache_foreign_reserve_percent=50\n"
            f"cache_stale_ttl=60\n"
            f"queue_timeout_ms={queue_timeout_ms}\n"
            f"stats_file={stats_path}\n"
            f"stats_interval=5\n"
            + extra_conf
        )
        stderr_path = root / "stderr.log"
        stdout_path = root / "stdout.log"
        with stderr_path.open("w") as err_f, stdout_path.open("w") as out_f:
            proc = subprocess.Popen(
                [str(self.binary), "start", "-c", str(conf), "--cpu", "2"],
                stdout=out_f, stderr=err_f,
            )
            try:
                deadline = time.monotonic() + 5.0
                while True:
                    if proc.poll() is not None:
                        raise RuntimeError(f"service exited early: {stderr_path.read_text()}")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.05):
                            break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError("service TCP listener not ready")
                        time.sleep(0.02)
                yield conf
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                code = proc.wait(timeout=8)
                if code != 0:
                    raise RuntimeError(f"service exited {code}: {stderr_path.read_text()}")

    def run_all(self) -> dict:
        # Use a short /tmp dir so AF_UNIX sun_path stays well under 100 bytes on macOS.
        with tempfile.TemporaryDirectory(prefix="mdmg-", dir="/tmp") as td:
            root = Path(td)
            rules = self.write_rules(root)
            port = unused_tcp_udp_port()
            us_port = unused_tcp_udp_port()
            sock_path = root / "ctrl.sock"
            stats_path = self.output / "stats.json"

            # Safety: refusing to overwrite an existing regular file at control_socket.
            bad_sock = root / "not-a-sock"
            bad_sock.write_text("keep-me\n")
            bad_conf = root / "bad.conf"
            bad_conf.write_text(
                f"listen_udp=127.0.0.1:{unused_tcp_udp_port()}\n"
                f"control_socket={bad_sock}\n"
                f"cn_domain_file={rules['cn']}\n"
                f"cn_upstream=127.0.0.1:{self.upstreams['cn'].port}\n"
                f"foreign_upstream=127.0.0.1:{self.upstreams['foreign'].port}\n"
            )
            bad = subprocess.run([str(self.binary), "start", "-c", str(bad_conf), "--cpu", "1"],
                                 capture_output=True, text=True, timeout=5)
            self.require(bad.returncode != 0, "regular control_socket path must be rejected")
            self.require(bad_sock.read_text() == "keep-me\n", "existing file must not be deleted")

            with self.start_service(root, port, us_port, sock_path, stats_path, rules) as conf:
                self.require((sock_path.stat().st_mode & 0o777) == 0o600, "control_socket must be 0600")

                # 1. Routing precedence and namespace isolation.
                checks = [
                    ("www.cn", "192.0.2.10", "cn"),
                    ("normal.foreign.test", "198.51.100.20", "foreign"),
                    ("gemini.cn", "203.0.113.30", "jp"),
                    ("api.us.example.test", "203.0.113.40", "us"),
                    ("api.claude.example.test", "203.0.113.50", "nobrand"),
                ]
                for name, expected_ip, tag in checks:
                    res, _ = dns_udp(port, name, 1)
                    self.require(res["rcode"] == 0 and res["addresses"] == [expected_ip],
                                 f"{name} expected {expected_ip}, got {res}")
                    self.require(self.upstreams[tag].count(name, 1) == 1, f"{tag} should see {name} once")

                # Same domain sent via dedicated US listener stays isolated from JP cache.
                res_us, _ = dns_udp(us_port, "gemini.cn", 1)
                self.require(res_us["addresses"] == ["203.0.113.40"], f"dedicated US listener got {res_us}")
                res_jp, _ = dns_udp(port, "gemini.cn", 1)
                self.require(res_jp["addresses"] == ["203.0.113.30"], f"JP cache polluted: {res_jp}")

                # 2. filter_aaaa on custom groups (UDP and TCP), untouched on cn/foreign.
                for name, tag in [("gemini.cn", "jp"), ("api.us.example.test", "us"), ("api.claude.example.test", "nobrand")]:
                    res6_u, _ = dns_udp(port, name, 28)
                    res6_t = dns_tcp(port, name, 28)
                    self.require(res6_u["rcode"] == 0 and res6_u["answers"] == 0, f"UDP AAAA not filtered for {name}: {res6_u}")
                    self.require(res6_t["rcode"] == 0 and res6_t["answers"] == 0, f"TCP AAAA not filtered for {name}: {res6_t}")
                    self.require(self.upstreams[tag].count(name, 28) == 0, f"filtered AAAA leaked to {tag}")
                res_cn6, _ = dns_udp(port, "www.cn", 28)
                res_fg6, _ = dns_udp(port, "normal.foreign.test", 28)
                self.require(res_cn6["addresses"] == ["2001:db8::10"] and res_fg6["addresses"] == ["2001:db8::20"],
                             "cn/foreign AAAA should pass through")

                # 3. Single-group flush (jp only) & stale-free cache invalidation.
                self.upstreams["jp"].set_answer(ipv4="203.0.113.31")
                self.upstreams["foreign"].set_answer(ipv4="198.51.100.21")
                self.upstreams["cn"].set_answer(ipv4="192.0.2.11")
                fl = subprocess.run([str(self.binary), "flush", "-s", str(sock_path), "jp"],
                                    capture_output=True, text=True, timeout=3)
                self.require(fl.returncode == 0 and "ok group=jp epoch=2" in fl.stdout, f"flush jp failed: {fl.stdout} {fl.stderr}")
                self.require(dns_udp(port, "gemini.cn", 1)[0]["addresses"] == ["203.0.113.31"], "jp cache not flushed")
                self.require(dns_udp(port, "normal.foreign.test", 1)[0]["addresses"] == ["198.51.100.20"], "foreign should stay cached")
                self.require(dns_udp(port, "www.cn", 1)[0]["addresses"] == ["192.0.2.10"], "cn should stay cached")

                # Unknown group flush returns nonzero.
                bad_fl = subprocess.run([str(self.binary), "flush", "-s", str(sock_path), "no-such-group"],
                                        capture_output=True, text=True, timeout=3)
                self.require(bad_fl.returncode != 0, "unknown group flush must fail")

                # all-foreign via -c config lookup flushes foreign/jp/us/nobrand, keeps cn cached.
                fl_all = subprocess.run([str(self.binary), "flush", "-c", str(conf), "all-foreign"],
                                        capture_output=True, text=True, timeout=3)
                self.require(fl_all.returncode == 0 and "flushed=4" in fl_all.stdout,
                             f"flush all-foreign failed: {fl_all.stdout} {fl_all.stderr}")
                self.require(dns_udp(port, "normal.foreign.test", 1)[0]["addresses"] == ["198.51.100.21"], "foreign not flushed")
                self.require(dns_udp(port, "www.cn", 1)[0]["addresses"] == ["192.0.2.10"], "cn should stay cached after all-foreign")

                # 4. Fault isolation: blackhole jp and flood its queue; other groups stay responsive.
                self.upstreams["jp"].set_answer(silent=True)
                with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
                    jp_futures = [pool.submit(dns_udp, port, f"hole{i}.jp.example.test", 1, 500 + i, 12.0) for i in range(24)]
                    time.sleep(0.15)
                    for name, expected_ip in [
                        ("alive-cn.cn", "192.0.2.11"),
                        ("alive-fg.foreign.test", "198.51.100.21"),
                        ("alive-us.us.example.test", "203.0.113.40"),
                        ("alive-nb.claude.example.test", "203.0.113.50"),
                    ]:
                        res, elapsed_ms = dns_udp(port, name, 1, 700, 1.0)
                        self.require(res["rcode"] == 0 and res["addresses"] == [expected_ip],
                                     f"{name} failed while jp blackholed: {res}")
                        self.require(elapsed_ms < 500.0, f"{name} stalled ({elapsed_ms:.1f} ms) during jp outage")
                    jp_results = [f.result()[0]["rcode"] for f in jp_futures]
                self.require(all(rc == 2 for rc in jp_results), f"expected SERVFAIL for blackholed jp, got {jp_results}")

            self.require(not sock_path.exists(), "control_socket should be unlinked on clean shutdown")

            stats = json.loads(stats_path.read_text())
            self.require(stats["schema"] == "diversion-dns-stats-v1", "stats schema")
            self.require(len(stats["breakdown"]) == 12, "UI-compatible 12 breakdown entries")
            self.require(sum(x["metrics"]["completed"] for x in stats["breakdown"]) == stats["total"]["completed"], "breakdown sum")
            self.require(len(stats["groups"]) == 5, f"expected 5 groups in stats, got {len(stats['groups'])}")
            by_name = {g["name"]: g for g in stats["groups"]}
            for gname in ("jp", "us", "nobrand"):
                self.require(by_name[gname]["aaaa_filtered"] == 2, f"{gname} aaaa_filtered expected 2, got {by_name[gname]['aaaa_filtered']}")
            self.require(by_name["cn"]["epoch"] == 1, "cn epoch should remain 1")
            self.require(by_name["jp"]["epoch"] == 3, f"jp epoch expected 3, got {by_name['jp']['epoch']}")
            self.require(by_name["foreign"]["epoch"] == 2, f"foreign epoch expected 2, got {by_name['foreign']['epoch']}")
            self.require(set(stats["cache_groups"]) == {"cn", "foreign", "jp", "us", "nobrand"}, "cache_groups keys")

            self.test_flush_inflight_coalescing_race(root, rules)
            self.test_flush_background_refresh_race(root, rules)
            self.test_filter_aaaa_blocks_svcb_https_hints(root, rules)
            self.test_dyn_group_ttl_cap_and_no_negative_cache(root, rules)
            self.test_fast_udp_retry_and_timeout(root, rules)
            self.test_direct_persistent_tcp_and_udp_sport_flush_race(root, rules)
            self.test_group_cache_disabled_local_forwarding(root, rules)
            return {
                "ok": True,
                "binary_sha256": hashlib.sha256(self.binary.read_bytes()).hexdigest(),
                "cases": [
                    "precedence_and_isolation",
                    "filter_aaaa",
                    "flush_epoch",
                    "fault_isolation",
                    "control_socket_safety",
                    "stats_schema",
                    "flush_inflight_coalescing_race",
                    "flush_background_refresh_race",
                    "filter_aaaa_blocks_svcb_https_hints",
                    "dyn_group_ttl_cap_and_no_negative_cache",
                    "fast_udp_retry_and_timeout",
                    "direct_persistent_tcp_and_udp_sport_flush_race",
                    "group_cache_disabled_local_forwarding",
                ],
            }

    def _reset_upstreams(self) -> None:
        defaults = {
            "cn": "192.0.2.10",
            "foreign": "198.51.100.20",
            "jp": "203.0.113.30",
            "us": "203.0.113.40",
            "nobrand": "203.0.113.50",
        }
        for tag, up in self.upstreams.items():
            if tag in defaults:
                up.set_answer(ipv4=defaults[tag], silent=False, ttl=60, rcode=0, nodata=False)
            up.reset_counts()

    def test_flush_inflight_coalescing_race(self, root: Path, rules: dict[str, Path]) -> None:
        """P0-01/02: post-flush identical query must never coalesce onto pre-flush in-flight job."""
        self._reset_upstreams()
        port = unused_tcp_udp_port()
        us_port = unused_tcp_udp_port()
        sock_path = root / "race.sock"
        stats_path = self.output / "stats-race.json"
        with self.start_service(root, port, us_port, sock_path, stats_path, rules,
                                queue_timeout_ms=2000, conf_name="race.conf"):
            self.require(dns_udp(port, "warm.cn", 1)[0]["addresses"] == ["192.0.2.10"], "warm cn")
            self.require(dns_udp(port, "warm.foreign.test", 1)[0]["addresses"] == ["198.51.100.20"], "warm foreign")
            self.require(dns_udp(port, "warm.us.example.test", 1)[0]["addresses"] == ["203.0.113.40"], "warm us")
            cn_before = self.upstreams["cn"].count("warm.cn", 1)
            fg_before = self.upstreams["foreign"].count("warm.foreign.test", 1)
            us_before = self.upstreams["us"].count("warm.us.example.test", 1)

            cases = [(f"race-u{i}.jp.example.test", False, 1) for i in range(1, 6)]
            cases += [(f"race-t{i}.jp.example.test", True, 1) for i in range(1, 4)]
            cases += [("race-dbl.jp.example.test", False, 2)]
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                for name, use_tcp, flushes in cases:
                    self.upstreams["jp"].set_answer(ipv4="192.0.2.92", ttl=60)
                    sent, release = self.upstreams["jp"].arm_hold(name, "192.0.2.91", 60)
                    sender = (lambda n: dns_tcp(port, n, 1, 901, 6.0)) if use_tcp else (lambda n: dns_udp(port, n, 1, 901, 6.0)[0])
                    sender2 = (lambda n: dns_tcp(port, n, 1, 902, 6.0)) if use_tcp else (lambda n: dns_udp(port, n, 1, 902, 6.0)[0])
                    fut1 = pool.submit(sender, name)
                    self.require(sent.wait(2.0), f"upstream did not receive {name}")
                    for _ in range(flushes):
                        fl = subprocess.run([str(self.binary), "flush", "-s", str(sock_path), "jp"],
                                            capture_output=True, text=True, timeout=3)
                        self.require(fl.returncode == 0 and "ok group=jp" in fl.stdout, f"flush jp failed: {fl.stdout} {fl.stderr}")
                    fut2 = pool.submit(sender2, name)
                    time.sleep(0.04)
                    release.set()
                    r1 = fut1.result(timeout=6.0)
                    r2 = fut2.result(timeout=6.0)
                    self.require(r1["rcode"] == 0 and r1["addresses"] == ["192.0.2.91"], f"old reply mismatch for {name}: {r1}")
                    self.require(r2["rcode"] == 0 and r2["addresses"] == ["192.0.2.92"],
                                 f"stale pre-flush answer leaked to post-flush query {name}: {r2}")
                    jp_cnt = self.upstreams["jp"].count(name, 1)
                    r3 = sender2(name)
                    self.require(r3["addresses"] == ["192.0.2.92"], f"post-race cache polluted for {name}: {r3}")
                    self.require(self.upstreams["jp"].count(name, 1) == jp_cnt, f"expected cache hit for {name}")

            self.require(dns_udp(port, "warm.cn", 1)[0]["addresses"] == ["192.0.2.10"], "cn lost")
            self.require(dns_udp(port, "warm.foreign.test", 1)[0]["addresses"] == ["198.51.100.20"], "foreign lost")
            self.require(dns_udp(port, "warm.us.example.test", 1)[0]["addresses"] == ["203.0.113.40"], "us lost")
            self.require(self.upstreams["cn"].count("warm.cn", 1) == cn_before, "cn refetched after flush jp")
            self.require(self.upstreams["foreign"].count("warm.foreign.test", 1) == fg_before, "foreign refetched after flush jp")
            self.require(self.upstreams["us"].count("warm.us.example.test", 1) == us_before, "us refetched after flush jp")

    def test_flush_background_refresh_race(self, root: Path, rules: dict[str, Path]) -> None:
        """P0-02/03: stale background refresh (positive or TTL=0) finishing after flush cannot overwrite or revoke new cache."""
        self._reset_upstreams()
        port = unused_tcp_udp_port()
        us_port = unused_tcp_udp_port()
        sock_path = root / "bgrace.sock"
        stats_path = self.output / "stats-bgrace.json"
        with self.start_service(root, port, us_port, sock_path, stats_path, rules,
                                queue_timeout_ms=2000, conf_name="bgrace.conf"):
            for name, held_ttl in [("bg-pos.jp.example.test", 60), ("bg-zero.jp.example.test", 0)]:
                self.upstreams["jp"].set_answer(ipv4="192.0.2.90", ttl=1)
                r0, _ = dns_udp(port, name, 1)
                self.require(r0["addresses"] == ["192.0.2.90"], f"seed failed for {name}: {r0}")
                time.sleep(1.3)
                sent, release = self.upstreams["jp"].arm_hold(name, "192.0.2.91", held_ttl)
                r_stale, _ = dns_udp(port, name, 1)
                self.require(r_stale["addresses"] == ["192.0.2.90"], f"expected stale .90 for {name}: {r_stale}")
                self.require(sent.wait(2.0), f"background refresh did not reach upstream for {name}")
                self.upstreams["jp"].set_answer(ipv4="192.0.2.92", ttl=60)
                fl = subprocess.run([str(self.binary), "flush", "-s", str(sock_path), "jp"],
                                    capture_output=True, text=True, timeout=3)
                self.require(fl.returncode == 0, f"flush jp failed: {fl.stdout} {fl.stderr}")
                r_new, _ = dns_udp(port, name, 1)
                self.require(r_new["addresses"] == ["192.0.2.92"], f"post-flush query failed for {name}: {r_new}")
                cnt_after_new = self.upstreams["jp"].count(name, 1)
                release.set()
                time.sleep(0.15)
                r_check, _ = dns_udp(port, name, 1)
                self.require(r_check["addresses"] == ["192.0.2.92"],
                             f"old bg refresh corrupted cache for {name}: {r_check}")
                self.require(self.upstreams["jp"].count(name, 1) == cnt_after_new,
                             f"old bg refresh revoked new cache for {name} (ttl={held_ttl})")

    def test_filter_aaaa_blocks_svcb_https_hints(self, root: Path, rules: dict[str, Path]) -> None:
        """P1-04: filter_aaaa=1 blocks AAAA(28), SVCB(64), HTTPS(65) over UDP+TCP while preserving A and cn/foreign dual-stack."""
        self._reset_upstreams()
        port = unused_tcp_udp_port()
        us_port = unused_tcp_udp_port()
        sock_path = root / "svcb.sock"
        stats_path = self.output / "stats-svcb.json"
        with self.start_service(root, port, us_port, sock_path, stats_path, rules, conf_name="svcb.conf"):
            for name, tag in [
                ("svcb.jp.example.test", "jp"),
                ("svcb.us.example.test", "us"),
                ("svcb.claude.example.test", "nobrand"),
            ]:
                self.require(dns_udp(port, name, 1)[0]["rcode"] == 0, f"A failed for {name}")
                for qtype in (28, 64, 65):
                    ru, _ = dns_udp(port, name, qtype)
                    rt = dns_tcp(port, name, qtype)
                    self.require(ru["rcode"] == 0 and ru["answers"] == 0 and not ru["has_ipv6hint"],
                                 f"UDP type {qtype} leaked for {name}: {ru}")
                    self.require(rt["rcode"] == 0 and rt["answers"] == 0 and not rt["has_ipv6hint"],
                                 f"TCP type {qtype} leaked for {name}: {rt}")
                    self.require(self.upstreams[tag].count(name, qtype) == 0,
                                 f"filtered type {qtype} hit upstream {tag}")
            for name in ("dual.cn", "dual.foreign.test"):
                for qtype in (28, 64, 65):
                    ru, _ = dns_udp(port, name, qtype)
                    rt = dns_tcp(port, name, qtype)
                    self.require(ru["rcode"] == 0 and ru["answers"] == 1, f"UDP type {qtype} blocked for {name}: {ru}")
                    self.require(rt["rcode"] == 0 and rt["answers"] == 1, f"TCP type {qtype} blocked for {name}: {rt}")

    def test_dyn_group_ttl_cap_and_no_negative_cache(self, root: Path, rules: dict[str, Path]) -> None:
        """P1-05: dyn group enforces max_ttl=60, keeps short TTL, disables negative caching, and flushes independently."""
        self._reset_upstreams()
        dyn_rules = root / "dyn.txt"
        dyn_rules.write_text("domain:dyn.example.test\n")
        dyn_up = GroupUpstream("dyn", "198.51.100.70", "2001:db8::70")
        self.upstreams["dyn"] = dyn_up
        try:
            port = unused_tcp_udp_port()
            us_port = unused_tcp_udp_port()
            sock_path = root / "dyn.sock"
            stats_path = self.output / "stats-dyn.json"
            extra = (
                f"group.dyn.domain_file={dyn_rules}\n"
                f"group.dyn.upstream=127.0.0.1:{dyn_up.port}\n"
                f"group.dyn.filter_aaaa=1\n"
                f"group.dyn.stale_ttl=0\n"
                f"group.dyn.max_ttl=60\n"
                f"group.dyn.cache_negative=0\n"
                f"group.dyn.workers=1\n"
            )
            with self.start_service(root, port, us_port, sock_path, stats_path, rules,
                                    extra_conf=extra, conf_name="dyn.conf"):
                dyn_up.set_answer(ipv4="198.51.100.70", ttl=300)
                r1, _ = dns_udp(port, "long.dyn.example.test", 1)
                r2, _ = dns_udp(port, "long.dyn.example.test", 1)
                self.require(r1["rcode"] == 0 and r1["addresses"] == ["198.51.100.70"] and r1["ttls"][0] <= 60,
                             f"dyn initial TTL not capped: {r1}")
                self.require(r2["rcode"] == 0 and r2["addresses"] == ["198.51.100.70"] and r2["ttls"][0] <= 60,
                             f"dyn cached TTL not capped: {r2}")
                self.require(dyn_up.count("long.dyn.example.test", 1) == 1, "dyn long TTL should be cached")

                dyn_up.set_answer(ipv4="198.51.100.70", ttl=15)
                rs, _ = dns_udp(port, "short.dyn.example.test", 1)
                self.require(rs["rcode"] == 0 and 1 <= rs["ttls"][0] <= 15, f"dyn short TTL extended: {rs}")

                for label, rcode, nodata in [("nx", 3, False), ("nd", 0, True), ("sf", 2, False)]:
                    qname = f"{label}.dyn.example.test"
                    dyn_up.set_answer(rcode=rcode, nodata=nodata, ttl=60)
                    a1, _ = dns_udp(port, qname, 1)
                    a2, _ = dns_udp(port, qname, 1)
                    self.require(a1["rcode"] == rcode and a2["rcode"] == rcode, f"{label} rcode mismatch: {a1} {a2}")
                    self.require(dyn_up.count(qname, 1) == 2,
                                 f"negative reply {label} must not be cached (count={dyn_up.count(qname, 1)})")

                dyn_up.set_answer(ipv4="198.51.100.71", rcode=0, nodata=False, ttl=300)
                self.require(dns_udp(port, "keep.jp.example.test", 1)[0]["addresses"] == ["203.0.113.30"], "seed jp")
                self.require(dns_udp(port, "keep.foreign.test", 1)[0]["addresses"] == ["198.51.100.20"], "seed fg")
                self.require(dns_udp(port, "keep.cn", 1)[0]["addresses"] == ["192.0.2.10"], "seed cn")
                self.upstreams["jp"].set_answer(ipv4="203.0.113.39")
                self.upstreams["foreign"].set_answer(ipv4="198.51.100.29")
                self.upstreams["cn"].set_answer(ipv4="192.0.2.19")
                fl = subprocess.run([str(self.binary), "flush", "-s", str(sock_path), "dyn"],
                                    capture_output=True, text=True, timeout=3)
                self.require(fl.returncode == 0 and "ok group=dyn" in fl.stdout, f"flush dyn failed: {fl.stdout} {fl.stderr}")
                rd, _ = dns_udp(port, "long.dyn.example.test", 1)
                self.require(rd["addresses"] == ["198.51.100.71"] and rd["ttls"][0] <= 60, f"dyn not flushed: {rd}")
                self.require(dns_udp(port, "keep.jp.example.test", 1)[0]["addresses"] == ["203.0.113.30"], "jp flushed by dyn")
                self.require(dns_udp(port, "keep.foreign.test", 1)[0]["addresses"] == ["198.51.100.20"], "foreign flushed by dyn")
                self.require(dns_udp(port, "keep.cn", 1)[0]["addresses"] == ["192.0.2.10"], "cn flushed by dyn")
        finally:
            self.upstreams.pop("dyn", None)
            dyn_up.close()

    def test_fast_udp_retry_and_timeout(self, root: Path, rules: dict[str, Path]) -> None:
        """P1-09: fast UDP retry recovers on first dropped packet; timeout_ms bounds blackhole."""
        self._reset_upstreams()
        port = unused_tcp_udp_port()
        us_port = unused_tcp_udp_port()
        sock_path = root / "retry.sock"
        stats_path = self.output / "stats-retry.json"
        extra = "group.jp.udp_retry_ms=250\ngroup.jp.upstream_timeout_ms=1200\n"
        with self.start_service(root, port, us_port, sock_path, stats_path, rules,
                                extra_conf=extra, conf_name="retry.conf"):
            self.upstreams["jp"].arm_drop_first("drop1.jp.example.test", 1)
            r, ms = dns_udp(port, "drop1.jp.example.test", 1, 0x4001, 3.0)
            self.require(r["rcode"] == 0 and r["addresses"] == ["203.0.113.30"], f"drop1 failed: {r}")
            self.require(ms < 700.0, f"fast retry too slow: {ms:.1f}ms")
            self.require(self.upstreams["jp"].count("drop1.jp.example.test", 1) == 2,
                         f"expected 2 upstream packets for drop1, got {self.upstreams['jp'].count('drop1.jp.example.test', 1)}")

            self.upstreams["jp"].set_answer(silent=True)
            rd, ms_dead = dns_udp(port, "dead.jp.example.test", 1, 0x4002, 4.0)
            self.require(rd["rcode"] == 2, f"expected SERVFAIL on timeout, got {rd}")
            self.require(ms_dead < 2200.0, f"upstream_timeout_ms=1200 exceeded: {ms_dead:.1f}ms")
            cnt = self.upstreams["jp"].count("dead.jp.example.test", 1)
            self.require(3 <= cnt <= 6, f"unexpected retry packet count under 1200ms backoff: {cnt}")
            self.upstreams["jp"].set_answer(silent=False)

    def test_direct_persistent_tcp_and_udp_sport_flush_race(self, root: Path, rules: dict[str, Path]) -> None:
        """P1-06a: same reused UDP source port and persistent TCP connection never leak pre-flush answer."""
        self._reset_upstreams()
        port = unused_tcp_udp_port()
        us_port = unused_tcp_udp_port()
        sock_path = root / "persist.sock"
        stats_path = self.output / "stats-persist.json"
        with self.start_service(root, port, us_port, sock_path, stats_path, rules,
                                queue_timeout_ms=2000, conf_name="persist.conf"):
            self.upstreams["jp"].set_answer(ipv4="192.0.2.92", ttl=60)
            # 1. Single reused UDP source port with concurrent IDs across flush.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as usock:
                usock.settimeout(4.0)
                for i in range(4):
                    name = f"sport{i}.jp.example.test"
                    sent, release = self.upstreams["jp"].arm_hold(name, "192.0.2.91", 60)
                    id1, id2 = 0x5100 + i * 2, 0x5101 + i * 2
                    usock.sendto(build_query(name, 1, id1), ("127.0.0.1", port))
                    self.require(sent.wait(2.0), f"sport hold not seen for {name}")
                    fl = subprocess.run([str(self.binary), "flush", "-s", str(sock_path), "jp"],
                                        capture_output=True, text=True, timeout=3)
                    self.require(fl.returncode == 0, f"flush jp failed: {fl.stdout} {fl.stderr}")
                    usock.sendto(build_query(name, 1, id2), ("127.0.0.1", port))
                    time.sleep(0.04)
                    release.set()
                    got = {}
                    for _ in range(2):
                        pkt = usock.recv(65535)
                        tx = struct.unpack("!H", pkt[:2])[0]
                        got[tx] = decode_response(pkt)["addresses"]
                    self.require(got.get(id1) == ["192.0.2.91"], f"old sport reply mismatch {got}")
                    self.require(got.get(id2) == ["192.0.2.92"], f"stale sport reply leaked {got}")

            # 2. Single persistent TCP connection across flush (sequential + queued).
            def recv_exact(s: socket.socket, n: int) -> bytes:
                buf = b""
                while len(buf) < n:
                    c = s.recv(n - len(buf))
                    if not c:
                        raise EOFError("tcp closed early")
                    buf += c
                return buf

            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as tsock:
                tsock.settimeout(5.0)
                name = "ptcp.jp.example.test"
                sent, release = self.upstreams["jp"].arm_hold(name, "192.0.2.91", 60)
                q1 = build_query(name, 1, 0x5201)
                q2 = build_query(name, 1, 0x5202)
                tsock.sendall(struct.pack("!H", len(q1)) + q1)
                self.require(sent.wait(2.0), "ptcp hold not seen")
                fl = subprocess.run([str(self.binary), "flush", "-s", str(sock_path), "jp"],
                                    capture_output=True, text=True, timeout=3)
                self.require(fl.returncode == 0, f"flush jp failed: {fl.stdout} {fl.stderr}")
                tsock.sendall(struct.pack("!H", len(q2)) + q2)
                time.sleep(0.04)
                release.set()
                got = {}
                for _ in range(2):
                    length = struct.unpack("!H", recv_exact(tsock, 2))[0]
                    pkt = recv_exact(tsock, length)
                    got[struct.unpack("!H", pkt[:2])[0]] = decode_response(pkt)["addresses"]
                self.require(got.get(0x5201) == ["192.0.2.91"], f"old ptcp reply mismatch {got}")
                self.require(got.get(0x5202) == ["192.0.2.92"], f"stale ptcp reply leaked {got}")

    def test_group_cache_disabled_local_forwarding(self, root: Path, rules: dict[str, Path]) -> None:
        """P1-06a: group.local cache=0 forwards bare hostnames, .lan, and PTR uncached."""
        self._reset_upstreams()
        local_rules = root / "local.txt"
        local_rules.write_text("domain:lan\ndomain:in-addr.arpa\nregexp:^[^.]+$\n")
        local_up = GroupUpstream("local", "192.0.2.201", "2001:db8::201")
        self.upstreams["local"] = local_up
        try:
            port = unused_tcp_udp_port()
            us_port = unused_tcp_udp_port()
            sock_path = root / "local.sock"
            stats_path = self.output / "stats-local.json"
            extra = (
                f"group.local.domain_file={local_rules}\n"
                f"group.local.upstream=127.0.0.1:{local_up.port}\n"
                f"group.local.cache=0\n"
                f"group.local.workers=1\n"
            )
            with self.start_service(root, port, us_port, sock_path, stats_path, rules,
                                    extra_conf=extra, conf_name="local.conf"):
                for qname, qtype in [("nas", 1), ("printer.lan", 1), ("1.100.168.192.in-addr.arpa", 12)]:
                    r1, _ = dns_udp(port, qname, qtype)
                    r2, _ = dns_udp(port, qname, qtype)
                    self.require(r1["rcode"] == 0 and r1["answers"] == 1 and r2["rcode"] == 0 and r2["answers"] == 1,
                                 f"local query failed {qname}: {r1} {r2}")
                    self.require(local_up.count(qname, qtype) == 2,
                                 f"local query {qname} was cached (count={local_up.count(qname, qtype)})")
                local_up.set_answer(ipv4="192.0.2.202")
                r3, _ = dns_udp(port, "printer.lan", 1)
                self.require(r3["addresses"] == ["192.0.2.202"], f"local IP change not reflected: {r3}")
                self.require(self.upstreams["cn"].count() == 0 and self.upstreams["foreign"].count() == 0,
                             "local queries leaked to cn/foreign")
        finally:
            self.upstreams.pop("local", None)
            local_up.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--application", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    suite = MultiGroupSuite(args.application, args.output)
    result = {"ok": False}
    try:
        result = suite.run_all()
    except BaseException:
        result = {"ok": False, "error": traceback.format_exc()}
        raise
    finally:
        suite.close()
        (args.output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
