# Network Port Scanner

A beginner cybersecurity project: a multi-threaded TCP port scanner that finds devices on a network, lists their open ports, flags risky exposed services and produces a security report.

**Libraries:** `socket`, `threading` (plus the standard library: `argparse`, `ipaddress`, `queue`, `json`, `html`). No `pip install` needed.

> **Legal & ethical rule:** only scan systems you own or have written permission to test. Scanning other people's networks can be illegal. The tool refuses to scan public IP addresses unless you pass `--authorized`.

## Features

| Requirement | How it is done |
|---|---|
| Scan devices on a network | Accepts an IP, hostname or CIDR range (`192.168.1.0/24`); host discovery finds live devices first |
| Identify open ports | TCP connect scan with `socket.connect_ex()` across a thread pool |
| Detect exposed services | Service names, banner grabbing and a risk table (HIGH / MEDIUM / LOW / INFO) with advice |
| Generate security reports | TXT, JSON and HTML reports saved to `reports/` |

## Quick start

```bash
python port_scanner.py 127.0.0.1                    # your own machine, common ports
python port_scanner.py 192.168.1.0/24 -p top        # your home/lab network
python port_scanner.py 192.168.1.10 -p 1-1024 -t 200
python port_scanner.py 192.168.1.10 -p 22,80,443 --format html
python port_scanner.py --help
```

**Safe practice target** (in one terminal):

```bash
python -m http.server 8000 --bind 127.0.0.1
```

then in another: `python port_scanner.py 127.0.0.1 -p 1-1024,8000`

## Options

| Flag | Meaning |
|---|---|
| `-p, --ports` | `top` (default), `all`, `1-1024`, or `22,80,443` |
| `-t, --threads` | Worker threads (default 100) |
| `--timeout` | Seconds to wait per connection (default 1.0) |
| `--no-banners` | Skip banner grabbing |
| `--skip-discovery` | Scan hosts even if they don't answer discovery probes (firewalled hosts) |
| `--authorized` | Confirm permission for non-private addresses |
| `--format` | `txt`, `json`, `html` or `all` (default) |
| `-o, --output-dir` | Report folder (default `reports`) |
| `-q, --quiet` | No live output |

## How it works

1. **Parse input**: ports (`parse_ports`) and targets (`parse_targets`, using `ipaddress`).
2. **Host discovery**: a host is "up" if a connection succeeds *or is refused* (a refusal still proves something answered).
3. **Thread pool**: every `(host, port)` pair goes into a `queue.Queue`; worker threads pull jobs until it is empty. Network scanning is I/O-bound (mostly waiting), so threads give a huge speed-up.
4. **Connect scan**: `connect_ex()` returns `0` when the port is open.
5. **Banner grabbing**: read the first line a service sends (e.g. `SSH-2.0-OpenSSH_8.9`) to learn the software/version.
6. **Risk assessment**: look up the port in the `RISKS` table.
7. **Report**: write TXT / JSON / HTML. Banners come from remote servers, so the HTML report escapes them (`html.escape`) to prevent injection.

A `threading.Lock` protects the shared results and console output so threads don't corrupt each other's data (a *race condition*).

## Project structure

```
port-scanner/
├── port_scanner.py      # the whole tool
├── tests/
│   └── test_scanner.py  # unit tests (run: python -m unittest discover -s tests -v)
├── reports/             # generated reports (git-ignored)
├── .gitignore
└── README.md
```

## Limitations (good discussion points)

- TCP connect scan only: no UDP, no stealth (SYN) scanning.
- IPv4 only.
- Firewalls that silently drop packets make hosts look "down" or ports look closed; use `--skip-discovery` and a longer `--timeout`.
- Risk ratings are generic, since real risk depends on the network, patch level and configuration.
- Banners can be fake or hidden.

## Student challenges

1. **Easy:** add more services and risk notes (e.g. 8000, 5000, 11211 Memcached).
2. **Easy:** add a progress counter (`scanned / total`).
3. **Medium:** add a `--rate-limit` so the scan is gentler on the network.
4. **Medium:** export a CSV report.
5. **Medium:** compare two JSON reports and show newly opened ports (a "change detection" feature).
6. **Hard:** add a UDP scan for DNS (53) and SNMP (161).
7. **Hard:** flag outdated versions by matching banners against a small vulnerable-versions list.
8. **Hard:** build a Flask page that uploads a JSON report and shows it as a dashboard.

## Defending against port scans (the blue-team side)

Close services you don't need, firewall everything else, put admin services (SSH/RDP/databases) behind a VPN, and log or alert on one IP hitting many ports quickly.
