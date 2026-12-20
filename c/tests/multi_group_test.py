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
    for index in range(an + ns + ar):
        _, offset = read_name(packet, offset)
        typ, cls, _, length = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        data = packet[offset:offset + length]
        if index < an and cls == 1 and typ in (1, 28):
            addresses.append(str(ipaddress.ip_address(data)))
        offset += length
    return {"rcode": flags & 15, "answers": an, "addresses": addresses}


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
        self.silent = False
        self.lock = threading.Lock()
        self.queries: list[tuple[str, int]] = []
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

    def set_answer(self, ipv4: str | None = None, silent: bool | None = None) -> None:
        with self.lock:
            if ipv4 is not None:
                self.ipv4 = ipv4
            if silent is not None:
                self.silent = silent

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
            with self.lock:
                self.queries.append((name, qtype))
                if self.silent:
                    continue
                addr = self.ipv6 if qtype == 28 else self.ipv4
            packed = ipaddress.ip_address(addr).packed
            body = b"\xc0\x0c" + struct.pack("!HHIH", qtype, qclass, 60, len(packed)) + packed
            resp = data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + data[12:end] + body
            with contextlib.suppress(OSError):
                self.sock.sendto(resp, peer)

    def close(self) -> None:
        self.stop.set()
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
                      rules: dict[str, Path], queue_timeout_ms: int = 200):
        conf = root / "config.conf"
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
            return {
                "ok": True,
                "binary_sha256": hashlib.sha256(self.binary.read_bytes()).hexdigest(),
                "cases": ["precedence_and_isolation", "filter_aaaa", "flush_epoch", "fault_isolation", "control_socket_safety", "stats_schema"],
            }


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
