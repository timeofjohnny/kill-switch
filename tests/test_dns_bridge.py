#!/usr/bin/env python3
"""Integration & resilience tests for macos/dns/main.swift (vpn-ks-dns).
Runs on an ephemeral 127.0.0.1 port without sudo and never touches live pf or VPN."""

import os
import socket
import struct
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DNS_SRC = REPO_ROOT / "macos" / "dns" / "main.swift"


def build_dns_query(domain: str, txid: int = 0x1234, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
    question = qname + struct.pack("!HH", qtype, 1)
    return header + question


def find_free_udp_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestDnsBridge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.bin_path = Path(cls.tmpdir.name) / "vpn-ks-dns"
        res = subprocess.run(
            ["swiftc", "-O", "-swift-version", "5", "-warnings-as-errors", str(DNS_SRC), "-o", str(cls.bin_path)],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed to compile vpn-ks-dns:\n{res.stderr}")

        cls.port = find_free_udp_tcp_port()
        cls.proc = subprocess.Popen(
            [str(cls.bin_path), "--port", str(cls.port), "--anchor", "com.killswitch.nonexistent.test"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # Wait up to 2s for listener to bind
        deadline = time.time() + 2.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            cls.proc.kill()
            raise RuntimeError("vpn-ks-dns did not start listening on loopback TCP port")

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "proc") and cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
        cls.tmpdir.cleanup()

    def test_malformed_udp_packet_does_not_crash_server(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(b"\x00\x01\x02", ("127.0.0.1", self.port))
            u.sendto(b"\xff" * 24, ("127.0.0.1", self.port))
        time.sleep(0.15)
        self.assertIsNone(self.proc.poll(), "vpn-ks-dns crashed on malformed UDP packet!")

    def test_malformed_tcp_packet_does_not_crash_server(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as s:
            s.sendall(struct.pack("!H", 4) + b"\x01\x02\x03\x04")
        time.sleep(0.15)
        self.assertIsNone(self.proc.poll(), "vpn-ks-dns crashed on malformed TCP packet!")

    def test_udp_and_tcp_doh_forwarding_preserves_txid(self):
        if os.environ.get("OFFLINE_TESTS") == "1":
            self.skipTest("Skipping live DoH lookup in offline mode")

        # UDP test
        q_udp = build_dns_query("example.com", txid=0xCAFE)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.settimeout(5.0)
            u.sendto(q_udp, ("127.0.0.1", self.port))
            resp, _ = u.recvfrom(4096)
        self.assertGreaterEqual(len(resp), 12)
        rx_txid, flags, _, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
        self.assertEqual(rx_txid, 0xCAFE, "UDP response TXID mismatch")
        self.assertEqual(flags & 0x8000, 0x8000, "QR bit must be set")
        self.assertEqual(flags & 0x000F, 0, f"Expected NOERROR (0), got RCODE={flags & 0x000F}")
        self.assertGreaterEqual(ancount, 1, "Expected >=1 A record for example.com")

        # TCP test
        q_tcp = build_dns_query("example.com", txid=0xBEEF)
        with socket.create_connection(("127.0.0.1", self.port), timeout=5.0) as s:
            s.settimeout(5.0)
            s.sendall(struct.pack("!H", len(q_tcp)) + q_tcp)
            raw_len = s.recv(2)
            self.assertEqual(len(raw_len), 2)
            msg_len = struct.unpack("!H", raw_len)[0]
            body = b""
            while len(body) < msg_len:
                chunk = s.recv(msg_len - len(body))
                if not chunk:
                    break
                body += chunk
        self.assertEqual(len(body), msg_len)
        tx_tcp, fl_tcp, _, an_tcp, _, _ = struct.unpack("!HHHHHH", body[:12])
        self.assertEqual(tx_tcp, 0xBEEF, "TCP response TXID mismatch")
        self.assertEqual(fl_tcp & 0x000F, 0)
        self.assertGreaterEqual(an_tcp, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
