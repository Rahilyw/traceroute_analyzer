#!/usr/bin/env python3
"""
traceroute_analyzer.py

Parse and analyze traceroute PCAP captures using only the Python standard
library. Reconstructs the network path from ICMP/UDP probe-reply pairs,
calculates per-hop RTTs, and reports fragmentation details.

Supports:
  - Linux traceroute (UDP probes, dst ports 33434-33625)
  - Windows traceroute (ICMP Echo Request / Echo Reply)
  - IP fragmentation across multiple datagrams
  - Batch analysis of entire directories
  - JSON output for pipeline integration
  - Optional rich-formatted tables (pip install rich)
"""

import argparse
import json
import math
import socket
import struct
import sys
from pathlib import Path

try:
    from rich.console import Console
    from rich.table import Table
    from rich import box
    from rich.panel import Panel
    _RICH = True
except ImportError:
    _RICH = False

PROTO_NAMES = {1: "ICMP", 17: "UDP"}

# ─────────────────────────────────────────────────────────────────────────────
# PCAP PARSING
# ─────────────────────────────────────────────────────────────────────────────

def read_packets(path: str) -> list:
    """
    Parse a PCAP file and return a list of IPv4 ICMP/UDP packet dicts.

    Manually unpacks the PCAP global header, then iterates over record
    headers and frame data. Supports both little-endian (0xa1b2c3d4) and
    big-endian (0xd4c3b2a1) magic numbers, as well as nanosecond-resolution
    captures (0xa1b23c4d).
    """
    packets = []
    try:
        with open(path, "rb") as f:
            hdr = f.read(24)
            if len(hdr) < 24:
                return packets

            magic = struct.unpack("<I", hdr[:4])[0]
            endian = "<" if magic in (0xa1b2c3d4, 0xa1b23c4d) else ">"
            ns_res = magic == 0xa1b23c4d  # nanosecond-resolution capture

            while True:
                rec = f.read(16)
                if len(rec) < 16:
                    break
                ts_sec, ts_frac, incl_len, _ = struct.unpack(endian + "IIII", rec)
                ts = ts_sec + ts_frac / (1_000_000_000.0 if ns_res else 1_000_000.0)
                data = f.read(incl_len)
                if len(data) < incl_len:
                    break

                # Need at least Ethernet (14) + IP (20) bytes
                if len(data) < 34:
                    continue
                if struct.unpack("!H", data[12:14])[0] != 0x0800:  # IPv4 only
                    continue

                ip_s = 14
                ihl = (data[ip_s] & 0x0F) * 4
                if ihl < 20 or len(data) < ip_s + ihl:
                    continue

                proto = data[ip_s + 9]
                if proto not in (1, 17):  # ICMP or UDP only
                    continue

                off_raw = struct.unpack("!H", data[ip_s + 6:ip_s + 8])[0]

                packets.append({
                    "ts":    ts,
                    "src":   socket.inet_ntoa(data[ip_s + 12:ip_s + 16]),
                    "dst":   socket.inet_ntoa(data[ip_s + 16:ip_s + 20]),
                    "proto": proto,
                    "ttl":   data[ip_s + 8],
                    "id":    struct.unpack("!H", data[ip_s + 4:ip_s + 6])[0],
                    "mf":    (off_raw >> 13) & 0x1,
                    "off":   (off_raw & 0x1FFF) * 8,   # convert 8-byte units → bytes
                    "data":  data,
                    "ip_s":  ip_s,
                    "ihl":   ihl,
                })
    except OSError as e:
        print(f"Error reading {path}: {e}", file=sys.stderr)
    return packets


# ─────────────────────────────────────────────────────────────────────────────
# ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def _transport_start(p: dict) -> int:
    return p["ip_s"] + p["ihl"]


def identify_source(pkts: list) -> tuple:
    """
    Return (source_ip, is_udp_mode).

    The source is the IP that sends the most outbound probes. UDP mode is
    detected by finding UDP packets whose destination port falls in the
    standard traceroute range (33434-33625).
    """
    counts = {}
    for p in pkts:
        ts = _transport_start(p)
        if p["proto"] == 17 and p["off"] == 0:
            counts[p["src"]] = counts.get(p["src"], 0) + 1
        elif p["proto"] == 1 and p["off"] == 0 and len(p["data"]) > ts:
            if p["data"][ts] == 8:  # ICMP Echo Request
                counts[p["src"]] = counts.get(p["src"], 0) + 1

    if not counts:
        return None, False

    src_ip = max(counts, key=counts.get)

    is_udp = False
    for p in pkts:
        if p["src"] != src_ip or p["proto"] != 17 or p["off"] != 0:
            continue
        ts = _transport_start(p)
        if len(p["data"]) >= ts + 4:
            dst_port = struct.unpack("!H", p["data"][ts + 2:ts + 4])[0]
            if 33434 <= dst_port <= 33625:
                is_udp = True
                break

    return src_ip, is_udp


def collect_probes(pkts: list, src_ip: str, is_udp: bool) -> tuple:
    """
    Collect outbound probes from the source node.

    Returns:
        probes          match_key -> [probe packets]  (UDP src port or ICMP seq)
        probe_by_id     ip_id -> [all source packets with that IP ID]
        frag_groups     ip_id -> [fragments: mf=1 or off>0]
        probes_per_ttl  ttl -> probe count
    """
    probes = {}
    probe_by_id = {}
    frag_groups = {}
    probes_per_ttl = {}

    for p in pkts:
        if p["src"] != src_ip:
            continue

        ts = _transport_start(p)
        probe_by_id.setdefault(p["id"], []).append(p)

        if p["mf"] == 1 or p["off"] > 0:
            frag_groups.setdefault(p["id"], []).append(p)

        # Only the first fragment carries the transport header we match on
        if p["off"] != 0:
            continue

        if is_udp and p["proto"] == 17:
            if len(p["data"]) < ts + 4:
                continue
            dst_port = struct.unpack("!H", p["data"][ts + 2:ts + 4])[0]
            if not (33434 <= dst_port <= 33625):
                continue
            key = struct.unpack("!H", p["data"][ts:ts + 2])[0]  # UDP source port
            probes.setdefault(key, []).append(p)
            probes_per_ttl[p["ttl"]] = probes_per_ttl.get(p["ttl"], 0) + 1

        elif not is_udp and p["proto"] == 1:
            if len(p["data"]) > ts and p["data"][ts] == 8:  # Echo Request
                if len(p["data"]) >= ts + 8:
                    key = struct.unpack("!H", p["data"][ts + 6:ts + 8])[0]  # ICMP seq
                    probes.setdefault(key, []).append(p)
                    probes_per_ttl[p["ttl"]] = probes_per_ttl.get(p["ttl"], 0) + 1

    return probes, probe_by_id, frag_groups, probes_per_ttl


def match_replies(pkts: list, src_ip: str, is_udp: bool,
                  probes: dict, probe_by_id: dict) -> tuple:
    """
    Match ICMP reply packets back to their outbound probes and compute RTTs.

    Handles:
      - ICMP type 11 (TTL Exceeded)        → intermediate router
      - ICMP type 3  (Port Unreachable)    → ultimate destination (UDP/Linux)
      - ICMP type 0  (Echo Reply)          → ultimate destination (ICMP/Windows)

    For fragmented datagrams, RTT is measured from each individual fragment's
    send time to the single ICMP reply that covers the whole datagram.

    Returns:
        rtt_results   router_ip -> [RTT samples in ms]
        hop_order     router_ip -> minimum probe TTL seen (used for hop sorting)
        first_seen    router_ip -> earliest reply timestamp (tiebreaker)
        ultimate_dst  IP of the final destination, or None
    """
    rtt_results = {}
    hop_order = {}
    first_seen = {}
    ultimate_dst = None

    for p in pkts:
        if p["dst"] != src_ip or p["proto"] != 1:
            continue

        ts = _transport_start(p)
        if len(p["data"]) <= ts:
            continue

        icmp_type = p["data"][ts]
        router = p["src"]

        if icmp_type in (11, 3):
            # The original IP/transport header is echoed 8 bytes into the ICMP payload
            inner_ip_s = ts + 8
            if len(p["data"]) < inner_ip_s + 20:
                continue
            inner_ihl = (p["data"][inner_ip_s] & 0x0F) * 4
            inner_proto = p["data"][inner_ip_s + 9]
            inner_ts = inner_ip_s + inner_ihl

            key = None
            if is_udp and inner_proto == 17 and len(p["data"]) >= inner_ts + 2:
                key = struct.unpack("!H", p["data"][inner_ts:inner_ts + 2])[0]
            elif not is_udp and inner_proto == 1 and len(p["data"]) >= inner_ts + 8:
                key = struct.unpack("!H", p["data"][inner_ts + 6:inner_ts + 8])[0]

            if key is None or key not in probes:
                continue

            if icmp_type == 3:
                ultimate_dst = router

        elif icmp_type == 0 and not is_udp:
            if len(p["data"]) < ts + 8:
                continue
            key = struct.unpack("!H", p["data"][ts + 6:ts + 8])[0]
            if key not in probes:
                continue
            ultimate_dst = router

        else:
            continue

        if router not in first_seen or p["ts"] < first_seen[router]:
            first_seen[router] = p["ts"]

        # Only consider probes sent before this reply
        matching = [pr for pr in probes[key] if pr["ts"] < p["ts"]]
        if not matching:
            continue

        # Group by most-recent send time to handle retransmissions
        latest = max(pr["ts"] for pr in matching)
        recent = [pr for pr in matching if abs(pr["ts"] - latest) < 1.0]

        min_ttl = min(pr["ttl"] for pr in recent)
        if router not in hop_order or min_ttl < hop_order[router]:
            hop_order[router] = min_ttl

        # One reply covers all fragments of the same datagram — measure each
        seen_ids = set()
        for pr in recent:
            if pr["id"] not in seen_ids:
                seen_ids.add(pr["id"])
                for frag in probe_by_id.get(pr["id"], [pr]):
                    rtt = (p["ts"] - frag["ts"]) * 1000.0
                    if rtt >= 0:
                        rtt_results.setdefault(router, []).append(rtt)

    return rtt_results, hop_order, first_seen, ultimate_dst


def fragmentation_info(frag_groups: dict, probe_by_id: dict) -> tuple:
    """
    Return (fragment_count, last_fragment_offset_bytes) for the first
    fragmented datagram found. Returns (0, 0) if no fragmentation is present.
    """
    real_frag_ids = {
        ip_id: frags
        for ip_id, frags in frag_groups.items()
        if any(f["mf"] == 1 for f in frags)
    }
    if not real_frag_ids:
        return 0, 0

    sample_id = sorted(real_frag_ids.keys())[0]
    actual = [f for f in probe_by_id.get(sample_id, [])
              if f["mf"] == 1 or f["off"] > 0]
    if not actual:
        return 0, 0

    return len(actual), max(f["off"] for f in actual)


def analyze_pcap(path: str) -> dict:
    """
    Run the full analysis pipeline on a single PCAP file.
    Returns a result dict, or None if the file cannot be analyzed.
    """
    pkts = read_packets(path)
    if not pkts:
        return None

    src_ip, is_udp = identify_source(pkts)
    if not src_ip:
        return None

    probes, probe_by_id, frag_groups, probes_per_ttl = collect_probes(
        pkts, src_ip, is_udp
    )
    rtt_results, hop_order, first_seen, ultimate_dst = match_replies(
        pkts, src_ip, is_udp, probes, probe_by_id
    )
    frag_count, frag_last_off = fragmentation_info(frag_groups, probe_by_id)

    proto_set = sorted({p["proto"] for p in pkts if p["proto"] in (1, 17)})
    intermediates = sorted(
        [ip for ip in hop_order if ip != ultimate_dst],
        key=lambda ip: (hop_order[ip], first_seen.get(ip, 0)),
    )

    rtts = {}
    for ip in intermediates + ([ultimate_dst] if ultimate_dst else []):
        samples = rtt_results.get(ip, [])
        if samples:
            avg = sum(samples) / len(samples)
            sd = math.sqrt(sum((x - avg) ** 2 for x in samples) / len(samples))
            rtts[ip] = {
                "avg_ms":   round(avg, 2),
                "sd_ms":    round(sd, 2),
                "samples":  len(samples),
            }

    return {
        "file":                 path,
        "mode":                 "UDP (Linux)" if is_udp else "ICMP (Windows)",
        "src":                  src_ip,
        "dst":                  ultimate_dst,
        "intermediates":        intermediates,
        "probes_per_ttl":       {str(k): v for k, v in sorted(probes_per_ttl.items())},
        "protocols":            proto_set,
        "fragments":            frag_count,
        "last_fragment_offset": frag_last_off,
        "rtts":                 rtts,
        "_stats": {
            "total_packets": len(pkts),
            "probe_keys":    len(probes),
            "frag_datagrams": len({
                ip_id for ip_id, frags in frag_groups.items()
                if any(f["mf"] == 1 for f in frags)
            }),
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# OUTPUT
# ─────────────────────────────────────────────────────────────────────────────

def _route_diagram(result: dict, unicode: bool = True) -> str:
    hops = [result["src"]] + result["intermediates"]
    if result["dst"]:
        hops.append(result["dst"])

    pipe  = "│" if unicode else "|"
    arrow = "▼" if unicode else "v"

    lines = []
    for i, ip in enumerate(hops):
        if ip == result["src"]:
            tag = "  (source)"
        elif ip == result["dst"]:
            tag = "  (destination)"
        else:
            t = result["rtts"].get(ip)
            tag = f"  ~{t['avg_ms']:.1f} ms +/-{t['sd_ms']:.1f} ms" if t else ""
        lines.append(f"  {ip}{tag}")
        if i < len(hops) - 1:
            lines.append(f"       {pipe}")
            lines.append(f"       {arrow}")
    return "\n".join(lines)


def print_plain(result: dict, verbose: bool = False) -> None:
    r = result
    print(f"The IP address of the source node: {r['src']}")
    print(f"The IP address of ultimate destination node: {r['dst']}")

    print("The IP addresses of the intermediate destination nodes:")
    for i, ip in enumerate(r["intermediates"], 1):
        sep = "," if i < len(r["intermediates"]) else "."
        print(f"  router {i}: {ip}{sep}")

    print("\nThe number of probes per TTL:")
    for ttl, count in r["probes_per_ttl"].items():
        print(f"  TTL {ttl}: {count} probes")

    print("\nThe values in the protocol field of IP headers:")
    for proto in r["protocols"]:
        print(f"  {proto}: {PROTO_NAMES.get(proto, str(proto))}")

    print(f"\nThe number of fragments created from the original datagram: {r['fragments']}")
    print(f"The offset of the last fragment: {r['last_fragment_offset']} bytes")

    all_nodes = r["intermediates"] + ([r["dst"]] if r["dst"] else [])
    print()
    for ip in all_nodes:
        t = r["rtts"].get(ip)
        if t:
            print(f"The avg RTT between {r['src']} and {ip} is: "
                  f"{t['avg_ms']:.2f} ms, the s.d. is: {t['sd_ms']:.2f} ms")

    print("\nRoute:")
    print(_route_diagram(r, unicode=False))

    if verbose:
        s = r["_stats"]
        print(f"\n[verbose] packets parsed: {s['total_packets']}  "
              f"probe keys: {s['probe_keys']}  "
              f"fragmented datagrams: {s['frag_datagrams']}")


def print_rich(result: dict, console, verbose: bool = False) -> None:
    r = result
    name = Path(r["file"]).name

    console.print(Panel(
        f"[bold cyan]{name}[/bold cyan]   [dim]{r['mode']}[/dim]",
        expand=False,
    ))

    console.print("\n[bold]Route[/bold]")
    console.print(_route_diagram(r))

    all_nodes = r["intermediates"] + ([r["dst"]] if r["dst"] else [])
    if any(ip in r["rtts"] for ip in all_nodes):
        console.print()
        tbl = Table(box=box.SIMPLE, show_header=True, header_style="bold")
        tbl.add_column("Hop",     justify="right",  style="dim")
        tbl.add_column("Role",    justify="left")
        tbl.add_column("IP Address")
        tbl.add_column("Avg RTT", justify="right")
        tbl.add_column("Std Dev", justify="right")
        tbl.add_column("n",       justify="right",  style="dim")
        for hop, ip in enumerate(all_nodes, 1):
            role = "dst" if ip == r["dst"] else "router"
            t = r["rtts"].get(ip)
            if t:
                tbl.add_row(
                    str(hop), role, ip,
                    f"{t['avg_ms']:.2f} ms",
                    f"{t['sd_ms']:.2f} ms",
                    str(t["samples"]),
                )
        console.print(tbl)

    proto_str = "  ".join(
        f"{p} ({PROTO_NAMES.get(p, '?')})" for p in r["protocols"]
    )
    console.print(f"[dim]Protocols:[/dim]  {proto_str}")

    if r["fragments"] > 0:
        console.print(
            f"[dim]Fragments:[/dim]  {r['fragments']} fragments  "
            f"(last offset: {r['last_fragment_offset']} bytes)"
        )

    ttl_str = "  ".join(f"TTL {t}: {c}" for t, c in r["probes_per_ttl"].items())
    console.print(f"[dim]Probes/TTL:[/dim] {ttl_str}")

    if verbose:
        s = r["_stats"]
        console.print(
            f"[dim]Packets: {s['total_packets']}   "
            f"Probe keys: {s['probe_keys']}   "
            f"Fragmented datagrams: {s['frag_datagrams']}[/dim]"
        )
    console.print()


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="traceroute_analyzer",
        description=(
            "Analyze traceroute PCAP captures — zero third-party dependencies.\n\n"
            "Reconstructs the network path by matching ICMP replies to outbound\n"
            "probes, calculates per-hop RTTs, and reports fragmentation details.\n"
            "Supports Linux (UDP) and Windows (ICMP Echo) traceroute modes."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  %(prog)s samples/group1-trace1.pcap\n"
            "  %(prog)s samples/win_trace1.pcap --verbose\n"
            "  %(prog)s samples/*.pcap\n"
            "  %(prog)s --dir samples/\n"
            "  %(prog)s samples/group1-trace1.pcap --json\n"
        ),
    )
    parser.add_argument(
        "files", nargs="*", metavar="pcap_file",
        help="one or more PCAP files to analyze",
    )
    parser.add_argument(
        "-d", "--dir", metavar="DIR",
        help="analyze all .pcap files in a directory",
    )
    parser.add_argument(
        "-j", "--json", action="store_true",
        help="output results as JSON (omits _stats key unless --verbose)",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="show packet counts and other diagnostic detail",
    )
    parser.add_argument(
        "--no-color", action="store_true",
        help="disable rich formatting even if rich is installed",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    paths = []
    if args.dir:
        paths = sorted(Path(args.dir).glob("*.pcap"))
        if not paths:
            print(f"No .pcap files found in '{args.dir}'", file=sys.stderr)
            sys.exit(1)
    if args.files:
        paths += [Path(f) for f in args.files]

    if not paths:
        parser.print_help()
        sys.exit(0)

    results = []
    for path in paths:
        result = analyze_pcap(str(path))
        if result is None:
            print(f"Warning: could not analyze '{path}'", file=sys.stderr)
        else:
            results.append(result)

    if not results:
        sys.exit(1)

    if args.json:
        output = []
        for r in results:
            obj = {k: v for k, v in r.items() if args.verbose or not k.startswith("_")}
            output.append(obj)
        print(json.dumps(output if len(output) > 1 else output[0], indent=2))
        return

    use_rich = _RICH and not args.no_color
    if use_rich:
        console = Console()
        for r in results:
            print_rich(r, console, verbose=args.verbose)
    else:
        for i, r in enumerate(results):
            if len(results) > 1:
                sep = "=" * 60
                print(f"\n{sep}\nFILE: {r['file']}\n{sep}")
            print_plain(r, verbose=args.verbose)


if __name__ == "__main__":
    main()
