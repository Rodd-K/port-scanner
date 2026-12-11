#!/usr/bin/env python3
"""
Network Port Scanner  -  beginner cybersecurity project
=======================================================

What it does
------------
1. Takes one or more targets (IP, hostname, or a CIDR network like 192.168.1.0/24)
2. Finds which devices are alive (host discovery)
3. Scans their TCP ports using many threads at once
4. Identifies the service behind each open port (and grabs a banner)
5. Flags potentially exposed / risky services
6. Writes a security report (TXT, JSON and HTML)

Libraries: socket + threading (everything else is the Python standard library)

LEGAL NOTICE: Only scan systems you own or have written permission to test.
"""

import argparse
import errno
import html
import ipaddress
import json
import queue
import socket
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

# ---------------------------------------------------------------------------
# 1. KNOWLEDGE BASE: service names and risk ratings
# ---------------------------------------------------------------------------

MAX_HOSTS = 1024          # safety cap so a typo like /8 doesn't scan millions of hosts
DISCOVERY_PORTS = (80, 443, 22, 445, 3389, 135, 8080)
HTTP_PORTS = {80, 8000, 8080, 8888}

SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPCbind", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "Oracle DB", 2049: "NFS", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Alt",
    8000: "HTTP-Dev", 8443: "HTTPS-Alt", 8888: "HTTP-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
}

# port -> (risk level, why it matters / what to do)
RISKS = {
    21:    ("HIGH",   "FTP sends passwords in plain text. Use SFTP/FTPS instead."),
    23:    ("HIGH",   "Telnet is unencrypted and often brute-forced. Replace with SSH."),
    139:   ("HIGH",   "NetBIOS exposes file sharing and host information. Block at the firewall."),
    445:   ("HIGH",   "SMB is a favourite ransomware/worm target. Never expose it to the internet."),
    3389:  ("HIGH",   "Exposed RDP is a top ransomware entry point. Use a VPN and MFA."),
    5900:  ("HIGH",   "VNC is often weakly protected. Tunnel it through SSH or a VPN."),
    6379:  ("HIGH",   "Redis has no authentication by default. Bind to localhost and set a password."),
    9200:  ("HIGH",   "Elasticsearch is often left open with no login. Restrict access."),
    27017: ("HIGH",   "MongoDB has been mass-exposed in the past. Enable auth, bind to localhost."),
    110:   ("MEDIUM", "POP3 sends credentials in plain text. Use POP3S (995)."),
    111:   ("MEDIUM", "RPCbind can leak information about running services."),
    135:   ("MEDIUM", "MSRPC is commonly abused on Windows networks. Filter it."),
    143:   ("MEDIUM", "IMAP sends credentials in plain text. Use IMAPS (993)."),
    1433:  ("MEDIUM", "Database ports should not be reachable from untrusted networks."),
    1521:  ("MEDIUM", "Database ports should not be reachable from untrusted networks."),
    2049:  ("MEDIUM", "NFS can expose file systems if misconfigured."),
    3306:  ("MEDIUM", "Database ports should not be reachable from untrusted networks."),
    5432:  ("MEDIUM", "Database ports should not be reachable from untrusted networks."),
    22:    ("LOW",    "SSH is fine if keys are used and password login is disabled."),
    25:    ("LOW",    "Open SMTP relays get abused for spam. Make sure relaying is restricted."),
    53:    ("LOW",    "Public DNS can be abused for amplification attacks. Restrict recursion."),
    80:    ("LOW",    "Unencrypted HTTP. Redirect to HTTPS."),
    8080:  ("LOW",    "Alternative web port, often an admin panel or dev server. Verify it is intended."),
}
RISK_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


def service_name(port):
    """Return a friendly service name for a port."""
    if port in SERVICES:
        return SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def assess(port):
    """Return (risk, advice) for an open port."""
    return RISKS.get(port, ("INFO", "Open port. Confirm this service is needed and patched."))


# ---------------------------------------------------------------------------
# 2. INPUT PARSING
# ---------------------------------------------------------------------------

def parse_ports(spec):
    """'22,80,443' / '1-1024' / 'top' / 'all'  ->  sorted list of ints."""
    spec = spec.strip().lower()
    if spec == "top":
        return sorted(SERVICES)
    if spec == "all":
        return list(range(1, 65536))

    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                raise ValueError(f"Bad port range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))

    if not ports or any(p < 1 or p > 65535 for p in ports):
        raise ValueError("Ports must be between 1 and 65535")
    return sorted(ports)


def parse_targets(specs):
    """Turn IPs / hostnames / CIDR ranges into a de-duplicated list of IPv4 strings."""
    hosts = []
    for spec in specs:
        if "/" in spec:
            net = ipaddress.ip_network(spec, strict=False)
            if net.version != 4:
                raise ValueError("Only IPv4 is supported")
            hosts.extend(str(h) for h in net.hosts())
        else:
            try:
                ipaddress.IPv4Address(spec)
                hosts.append(spec)
            except ValueError:
                hosts.append(socket.gethostbyname(spec))   # DNS lookup

    hosts = list(dict.fromkeys(hosts))                      # de-dupe, keep order
    if len(hosts) > MAX_HOSTS:
        raise ValueError(f"Too many hosts ({len(hosts)}). Maximum is {MAX_HOSTS}.")
    return hosts


def needs_authorization(hosts):
    """True if any target is NOT a private/loopback address (i.e. someone else's network)."""
    for h in hosts:
        ip = ipaddress.IPv4Address(h)
        if not (ip.is_private or ip.is_loopback or ip.is_link_local):
            return True
    return False


# ---------------------------------------------------------------------------
# 3. THE SCANNER (socket + threading)
# ---------------------------------------------------------------------------

class Scanner:
    def __init__(self, ports, threads=100, timeout=1.0, banners=True, verbose=True):
        self.ports = ports
        self.threads = threads
        self.timeout = timeout
        self.banners = banners
        self.verbose = verbose

        self.alive = []        # hosts that responded
        self.results = {}      # ip -> list of finding dicts
        self._lock = threading.Lock()      # protects shared data + printing
        self._stop = threading.Event()     # lets Ctrl+C stop the workers

    def stop(self):
        self._stop.set()

    def log(self, message):
        if self.verbose:
            with self._lock:
                print(message, flush=True)

    # ----- thread pool ------------------------------------------------------
    def _run_pool(self, items, work_fn):
        """Run work_fn(item) for every item using a pool of worker threads."""
        jobs = queue.Queue()
        for item in items:
            jobs.put(item)

        def worker():
            while not self._stop.is_set():
                try:
                    item = jobs.get_nowait()
                except queue.Empty:
                    return
                try:
                    work_fn(item)
                except Exception:      # one bad probe must never kill a worker
                    pass

        count = max(1, min(self.threads, jobs.qsize()))
        pool = [threading.Thread(target=worker, daemon=True) for _ in range(count)]
        for t in pool:
            t.start()
        for t in pool:
            t.join()

    # ----- host discovery ---------------------------------------------------
    def host_is_up(self, ip):
        """
        A host is 'up' if it accepts a connection OR actively refuses one.
        A refusal (RST) still proves a device is there answering us.
        """
        for port in DISCOVERY_PORTS:
            if self._stop.is_set():
                return False
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            try:
                code = s.connect_ex((ip, port))
                if code == 0 or code == errno.ECONNREFUSED:
                    return True
            except OSError:
                pass
            finally:
                s.close()
        return False

    def discover(self, hosts):
        def check(ip):
            if self.host_is_up(ip):
                with self._lock:
                    self.alive.append(ip)
                self.log(f"[+] Host up: {ip}")

        self._run_pool(hosts, check)
        self.alive.sort(key=lambda h: tuple(int(p) for p in h.split(".")))
        return self.alive

    # ----- port scanning ----------------------------------------------------
    def grab_banner(self, sock, port):
        """Read the first line a service sends (many announce their software/version)."""
        try:
            if port in HTTP_PORTS:
                sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            raw = sock.recv(512).decode("utf-8", errors="replace")
        except OSError:
            return ""
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        if not lines:
            return ""
        chosen = lines[0]
        for ln in lines:                       # for HTTP, the Server: header is more useful
            if ln.lower().startswith("server:"):
                chosen = ln
                break
        return "".join(c for c in chosen if c.isprintable())[:100]

    def scan_port(self, target):
        ip, port = target
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            if s.connect_ex((ip, port)) != 0:
                return                           # closed or filtered
            banner = self.grab_banner(s, port) if self.banners else ""
        except OSError:
            return
        finally:
            s.close()

        risk, advice = assess(port)
        finding = {
            "port": port,
            "service": service_name(port),
            "banner": banner,
            "risk": risk,
            "advice": advice,
        }
        with self._lock:
            self.results.setdefault(ip, []).append(finding)
        self.log(f"[+] {ip}:{port:<5} open  {finding['service']:<14} [{risk}]"
                 + (f"  {banner}" if banner else ""))

    def scan(self, hosts, discovery=True):
        """Full pipeline: discover hosts, then scan every (host, port) pair."""
        targets = self.discover(hosts) if discovery else list(hosts)
        if not discovery:
            self.alive = list(hosts)
        jobs = [(ip, port) for ip in targets for port in self.ports]
        self._run_pool(jobs, self.scan_port)
        for findings in self.results.values():
            findings.sort(key=lambda f: f["port"])
        return self.results


# ---------------------------------------------------------------------------
# 4. REPORTING
# ---------------------------------------------------------------------------

def summarise(results):
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for findings in results.values():
        for f in findings:
            counts[f["risk"]] += 1
    return counts


def build_meta(args_targets, hosts, scanner, started, duration):
    return {
        "generated": started.strftime("%Y-%m-%d %H:%M:%S"),
        "targets": args_targets,
        "hosts_scanned": len(hosts),
        "hosts_up": len(scanner.alive),
        "ports_per_host": len(scanner.ports),
        "duration_seconds": round(duration, 2),
        "summary": summarise(scanner.results),
    }


def report_text(meta, results):
    lines = [
        "=" * 64,
        "  NETWORK PORT SCAN REPORT",
        "=" * 64,
        f"Generated : {meta['generated']}",
        f"Targets   : {', '.join(meta['targets'])}",
        f"Hosts     : {meta['hosts_up']} up / {meta['hosts_scanned']} scanned",
        f"Ports     : {meta['ports_per_host']} per host",
        f"Duration  : {meta['duration_seconds']}s",
        "",
        "SUMMARY (open ports by risk)",
        "  HIGH: {HIGH}   MEDIUM: {MEDIUM}   LOW: {LOW}   INFO: {INFO}".format(**meta["summary"]),
        "",
    ]
    if not results:
        lines.append("No open ports found.")
    for ip in sorted(results, key=lambda h: tuple(int(p) for p in h.split("."))):
        lines.append("-" * 64)
        lines.append(f"HOST {ip}")
        lines.append("-" * 64)
        ordered = sorted(results[ip], key=lambda f: (RISK_ORDER[f["risk"]], f["port"]))
        for f in ordered:
            lines.append(f"  [{f['risk']:<6}] {f['port']}/tcp  {f['service']}")
            if f["banner"]:
                lines.append(f"           banner : {f['banner']}")
            lines.append(f"           advice : {f['advice']}")
        lines.append("")
    lines.append("Only scan systems you own or are authorised to test.")
    return "\n".join(lines)


def report_json(meta, results):
    return json.dumps({"meta": meta, "hosts": results}, indent=2)


def report_html(meta, results):
    e = html.escape   # banners come from remote servers: ALWAYS escape untrusted text
    s = meta["summary"]
    rows = []
    for ip in sorted(results, key=lambda h: tuple(int(p) for p in h.split("."))):
        for f in sorted(results[ip], key=lambda f: (RISK_ORDER[f["risk"]], f["port"])):
            rows.append(
                f"<tr><td>{e(ip)}</td><td>{f['port']}</td><td>{e(f['service'])}</td>"
                f"<td><span class='b {f['risk'].lower()}'>{f['risk']}</span></td>"
                f"<td class='mono'>{e(f['banner'])}</td><td>{e(f['advice'])}</td></tr>"
            )
    body = "\n".join(rows) or "<tr><td colspan='6'>No open ports found.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Port Scan Report</title>
<style>
 body{{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;margin:0;padding:24px}}
 h1{{margin:0 0 4px}} .sub{{color:#8b949e;margin-bottom:20px}}
 .cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}}
 .card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px 18px}}
 .card b{{display:block;font-size:24px}}
 .wrap{{overflow-x:auto}}
 table{{border-collapse:collapse;width:100%;background:#161b22}}
 th,td{{border:1px solid #30363d;padding:8px 10px;text-align:left;vertical-align:top}}
 th{{background:#21262d}} .mono{{font-family:monospace;font-size:12px}}
 .b{{padding:2px 8px;border-radius:10px;font-size:12px;font-weight:700;color:#0d1117}}
 .high{{background:#f85149}} .medium{{background:#d29922}} .low{{background:#3fb950}} .info{{background:#58a6ff}}
</style></head><body>
<h1>Network Port Scan Report</h1>
<div class="sub">{e(meta['generated'])} &middot; Targets: {e(', '.join(meta['targets']))} &middot; {meta['duration_seconds']}s</div>
<div class="cards">
 <div class="card"><b>{meta['hosts_up']}/{meta['hosts_scanned']}</b>hosts up</div>
 <div class="card"><b style="color:#f85149">{s['HIGH']}</b>high</div>
 <div class="card"><b style="color:#d29922">{s['MEDIUM']}</b>medium</div>
 <div class="card"><b style="color:#3fb950">{s['LOW']}</b>low</div>
 <div class="card"><b style="color:#58a6ff">{s['INFO']}</b>info</div>
</div>
<div class="wrap"><table>
<tr><th>Host</th><th>Port</th><th>Service</th><th>Risk</th><th>Banner</th><th>Recommendation</th></tr>
{body}
</table></div>
<p class="sub">Only scan systems you own or are authorised to test.</p>
</body></html>"""


def write_reports(meta, results, out_dir, fmt):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    builders = {
        "txt": report_text,
        "json": report_json,
        "html": report_html,
    }
    wanted = builders if fmt == "all" else {fmt: builders[fmt]}
    paths = []
    for ext, builder in wanted.items():
        path = out / f"scan_{stamp}.{ext}"
        path.write_text(builder(meta, results), encoding="utf-8")
        paths.append(path)
    return paths


# ---------------------------------------------------------------------------
# 5. COMMAND-LINE INTERFACE
# ---------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(
        description="Beginner TCP port scanner with risk-rated security reports.",
        epilog="Examples:\n"
               "  python port_scanner.py 127.0.0.1\n"
               "  python port_scanner.py 192.168.1.0/24 -p top\n"
               "  python port_scanner.py 192.168.1.10 -p 1-1024 -t 200\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("targets", nargs="+", help="IP, hostname or CIDR (e.g. 192.168.1.0/24)")
    p.add_argument("-p", "--ports", default="top",
                   help="'top' (default), 'all', a range '1-1024', or a list '22,80,443'")
    p.add_argument("-t", "--threads", type=int, default=100, help="worker threads (default 100)")
    p.add_argument("--timeout", type=float, default=1.0, help="seconds per connection (default 1.0)")
    p.add_argument("--no-banners", action="store_true", help="skip banner grabbing")
    p.add_argument("--skip-discovery", action="store_true",
                   help="scan every host even if it does not answer discovery probes")
    p.add_argument("--authorized", action="store_true",
                   help="confirm you have permission to scan non-private addresses")
    p.add_argument("-o", "--output-dir", default="reports", help="report folder (default: reports)")
    p.add_argument("--format", choices=["txt", "json", "html", "all"], default="all")
    p.add_argument("-q", "--quiet", action="store_true", help="no live output")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)

    try:
        ports = parse_ports(args.ports)
        hosts = parse_targets(args.targets)
    except (ValueError, socket.gaierror) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.threads < 1 or args.timeout <= 0:
        print("Error: --threads must be >= 1 and --timeout > 0", file=sys.stderr)
        return 2

    if needs_authorization(hosts) and not args.authorized:
        print("Refusing to scan non-private addresses without --authorized.\n"
              "Scanning networks you do not own or have permission to test may be illegal.",
              file=sys.stderr)
        return 3

    print(f"Scanning {len(hosts)} host(s), {len(ports)} port(s) each, {args.threads} threads...\n")
    scanner = Scanner(ports, args.threads, args.timeout,
                      banners=not args.no_banners, verbose=not args.quiet)

    started = datetime.now()
    t0 = time.time()
    try:
        scanner.scan(hosts, discovery=not args.skip_discovery)
    except KeyboardInterrupt:
        scanner.stop()
        print("\nInterrupted - writing a partial report.")
    duration = time.time() - t0

    meta = build_meta(args.targets, hosts, scanner, started, duration)
    paths = write_reports(meta, scanner.results, args.output_dir, args.format)

    s = meta["summary"]
    print(f"\nDone in {meta['duration_seconds']}s. {meta['hosts_up']} host(s) up. "
          f"Open ports - HIGH:{s['HIGH']} MEDIUM:{s['MEDIUM']} LOW:{s['LOW']} INFO:{s['INFO']}")
    for path in paths:
        print(f"Report saved: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
