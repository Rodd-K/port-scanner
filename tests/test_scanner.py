import socket
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import port_scanner as ps


class FakeServer:
    """A tiny TCP server on localhost so we can test against something real."""

    def __init__(self, banner=b""):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.banner = banner
        self._running = True
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while self._running:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            if self.banner:
                conn.sendall(self.banner)
            conn.close()

    def close(self):
        self._running = False
        self.sock.close()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ParsingTests(unittest.TestCase):
    def test_port_list_and_range(self):
        self.assertEqual(ps.parse_ports("22,80,100-102"), [22, 80, 100, 101, 102])

    def test_top_ports(self):
        self.assertIn(443, ps.parse_ports("top"))

    def test_invalid_ports(self):
        for bad in ("0", "70000", "90-80", "abc"):
            with self.assertRaises(ValueError):
                ps.parse_ports(bad)

    def test_cidr_expansion(self):
        self.assertEqual(ps.parse_targets(["10.0.0.0/30"]), ["10.0.0.1", "10.0.0.2"])

    def test_too_many_hosts(self):
        with self.assertRaises(ValueError):
            ps.parse_targets(["10.0.0.0/16"])

    def test_authorization_check(self):
        self.assertFalse(ps.needs_authorization(["192.168.1.5", "127.0.0.1"]))
        self.assertTrue(ps.needs_authorization(["8.8.8.8"]))


class ScanTests(unittest.TestCase):
    def test_finds_open_port_and_ignores_closed(self):
        server = FakeServer()
        closed = free_port()
        try:
            scanner = ps.Scanner([server.port, closed], timeout=0.5, verbose=False)
            results = scanner.scan(["127.0.0.1"])
        finally:
            server.close()
        found = [f["port"] for f in results["127.0.0.1"]]
        self.assertEqual(found, [server.port])

    def test_banner_grab(self):
        server = FakeServer(banner=b"SSH-2.0-OpenSSH_8.9\r\n")
        try:
            scanner = ps.Scanner([server.port], timeout=1, verbose=False)
            results = scanner.scan(["127.0.0.1"])
        finally:
            server.close()
        self.assertEqual(results["127.0.0.1"][0]["banner"], "SSH-2.0-OpenSSH_8.9")

    def test_discovery_sees_localhost(self):
        scanner = ps.Scanner([1], timeout=0.5, verbose=False)
        self.assertEqual(scanner.discover(["127.0.0.1"]), ["127.0.0.1"])

    def test_risk_assessment(self):
        self.assertEqual(ps.assess(23)[0], "HIGH")
        self.assertEqual(ps.assess(54321)[0], "INFO")


class ReportTests(unittest.TestCase):
    def test_html_report_escapes_banner(self):
        results = {"127.0.0.1": [{"port": 80, "service": "HTTP",
                                  "banner": "<script>alert(1)</script>",
                                  "risk": "LOW", "advice": "x"}]}
        meta = {"generated": "now", "targets": ["127.0.0.1"], "hosts_scanned": 1,
                "hosts_up": 1, "ports_per_host": 1, "duration_seconds": 0.1,
                "summary": ps.summarise(results)}
        out = ps.report_html(meta, results)
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertIn("&lt;script&gt;", out)


if __name__ == "__main__":
    unittest.main()
