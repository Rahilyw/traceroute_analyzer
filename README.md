# Traceroute PCAP Analyzer

A command-line tool that parses raw traceroute packet captures (`.pcap`) and reconstructs the network path — **with zero third-party dependencies**.

Built from scratch using only Python's standard library (`struct`, `socket`, `json`, `math`, `argparse`). Manually unpacks binary PCAP, Ethernet, and IPv4 headers byte-by-byte, then matches ICMP replies back to their original probes to compute per-hop round-trip times.

---

## Features

- **Dual-mode detection** — automatically identifies Linux (UDP probe) vs. Windows (ICMP Echo) traceroutes
- **IP fragmentation support** — correctly tracks fragment groups and computes RTT across all fragments of a datagram
- **Per-hop RTT** — average and standard deviation for every intermediate router and the final destination
- **Batch analysis** — pass multiple files or point at a directory with `--dir`
- **JSON output** — `--json` for pipeline integration or scripting
- **Rich formatting** — tables and a route diagram when [`rich`](https://github.com/Textualize/rich) is installed (graceful plain-text fallback)
- **Verbose mode** — `--verbose` exposes packet counts and diagnostic stats

---

## Installation

```bash
git clone https://github.com/yourusername/traceroute-analyzer.git
cd traceroute-analyzer

# Optional: install rich for colored output
pip install rich
```

No other dependencies required.

---

## Usage

```
usage: traceroute_analyzer [-h] [-d DIR] [-j] [-v] [--no-color] [pcap_file ...]

positional arguments:
  pcap_file          one or more PCAP files to analyze

options:
  -h, --help         show this help message and exit
  -d, --dir DIR      analyze all .pcap files in a directory
  -j, --json         output results as JSON
  -v, --verbose      show packet counts and diagnostic detail
  --no-color         disable rich formatting
```

### Examples

```bash
# Analyze a single capture
python traceroute_analyzer.py samples/group1-trace1.pcap

# Analyze all sample captures
python traceroute_analyzer.py --dir samples/

# Multiple files in one run
python traceroute_analyzer.py samples/win_trace1.pcap samples/win_trace2.pcap

# Export as JSON
python traceroute_analyzer.py samples/group1-trace1.pcap --json

# Plain text, no color
python traceroute_analyzer.py samples/traceroute-frag.pcap --no-color
```

### Sample output (with `rich`)

```
╭─ group1-trace1.pcap   UDP (Linux) ──────────────────────────╮
│                                                              │
╰──────────────────────────────────────────────────────────────╯

Route
  192.168.0.100  (source)
       │
       ▼
  10.0.0.1   ~1.2 ms ±0.1 ms
       │
       ▼
  172.16.4.2   ~8.7 ms ±0.3 ms
       │
       ▼
  ...
       │
       ▼
  8.8.8.8  (destination)

 Hop  Role    IP Address      Avg RTT     Std Dev      n
 ───  ──────  ──────────────  ──────────  ──────────  ──
   1  router  10.0.0.1         1.24 ms     0.11 ms    3
   2  router  172.16.4.2       8.73 ms     0.28 ms    3
  ...
   n  dst     8.8.8.8         45.21 ms     1.03 ms    3

Protocols:   1 (ICMP)  17 (UDP)
Probes/TTL:  TTL 1: 3  TTL 2: 3  ...
```

---

## How it works

### PCAP parsing

The PCAP global header contains a magic number (`0xa1b2c3d4` for little-endian, `0xd4c3b2a1` for big-endian) that determines byte order for all subsequent record headers. Each record header holds timestamps and the captured frame length. Ethernet frames are checked for EtherType `0x0800` (IPv4), then the IP header is unpacked to extract protocol, TTL, IP ID, fragment offset, and addresses.

### Traceroute modes

| Mode | OS | Probe type | Match key | Final reply |
|------|-----|-----------|-----------|-------------|
| UDP  | Linux | UDP, dst port 33434–33625 | UDP source port | ICMP type 3 (Port Unreachable) |
| ICMP | Windows | ICMP Echo Request (type 8) | ICMP sequence number | ICMP type 0 (Echo Reply) |

Intermediate routers respond with **ICMP type 11 (TTL Exceeded)** in both modes. The original IP/transport header is echoed inside the ICMP payload, which is how the reply gets matched back to the probe.

### RTT calculation

For each reply, matching probes are filtered to those sent before the reply timestamp. Retransmissions are handled by grouping on the most-recent send batch (within a 1-second window). For fragmented datagrams, RTT is computed from each fragment's send time so all fragment timings contribute to the same hop's RTT average.

### Hop ordering

Hops are sorted primarily by the minimum probe TTL that elicited a response from that router, with first-seen reply time as a tiebreaker to handle load-balanced paths where multiple routers reply to the same TTL.

---

## Sample captures

The `samples/` directory contains 14 captures used during development:

| File | Mode | Notes |
|------|------|-------|
| `group1-trace1.pcap` – `group1-trace5.pcap` | UDP (Linux) | Standard multi-hop paths |
| `group2-trace1.pcap` – `group2-trace5.pcap` | UDP (Linux) | Alternate paths |
| `win_trace1.pcap`, `win_trace2.pcap` | ICMP (Windows) | Windows `tracert` output |
| `traceroute-frag.pcap` | UDP (Linux) | IP fragmentation example |

---

## Context

Built as part of **CSc 361: Computer Communications and Networks** at the University of Victoria (Spring 2026).

⚠️ Academic Integrity Notice

- This repository is maintained for portfolio and educational purposes only. If you are currently enrolled in CSc 361 at the University of Victoria or a similar Networks course, please note that using this code in your own assignments may constitute a violation of Academic Integrity policies.
---
