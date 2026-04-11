#!/usr/bin/env python3
"""
Network Traffic Analyzer
========================
Real-time packet capture, protocol analysis, and threat detection tool.
Designed for security professionals and network administrators.

Usage:
    sudo python3 analyzer.py --interface eth0 --timeout 30 --output report.json
"""

import argparse
import json
import signal
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

try:
    from scapy.all import (
        ARP,
        DNS,
        DNSQR,
        ICMP,
        IP,
        TCP,
        UDP,
        Ether,
        Raw,
        conf,
        get_if_list,
        sniff,
    )
except ImportError:
    print("[!] scapy is required. Install with: pip install scapy")
    sys.exit(1)

try:
    from colorama import Fore, Style, init as colorama_init

    colorama_init(autoreset=True)
except ImportError:
    print("[!] colorama is required. Install with: pip install colorama")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def timestamp_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# ---------------------------------------------------------------------------
# Traffic Statistics
# ---------------------------------------------------------------------------

class TrafficStats:
    """Accumulates per-session traffic counters and metadata."""

    def __init__(self):
        self.start_time: float = time.time()
        self.total_packets: int = 0
        self.total_bytes: int = 0

        self.protocol_counts: Dict[str, int] = defaultdict(int)
        self.src_ip_counts: Dict[str, int] = defaultdict(int)
        self.dst_ip_counts: Dict[str, int] = defaultdict(int)
        self.src_dst_bytes: Dict[str, int] = defaultdict(int)

        self.dns_queries: List[Dict[str, str]] = []
        self.alerts: List[Dict[str, Any]] = []

        # Port-scan tracking: src_ip -> set of dst ports
        self._port_scan_tracker: Dict[str, set] = defaultdict(set)
        # Traffic spike tracking
        self._window_packets: List[float] = []

    # -- Derived metrics --------------------------------------------------

    @property
    def elapsed(self) -> float:
        return max(time.time() - self.start_time, 0.001)

    @property
    def packets_per_sec(self) -> float:
        return self.total_packets / self.elapsed

    @property
    def bytes_per_sec(self) -> float:
        return self.total_bytes / self.elapsed

    def top_talkers(self, n: int = 10) -> List[tuple]:
        return sorted(self.src_ip_counts.items(), key=lambda x: x[1], reverse=True)[:n]

    def top_destinations(self, n: int = 10) -> List[tuple]:
        return sorted(self.dst_ip_counts.items(), key=lambda x: x[1], reverse=True)[:n]


# ---------------------------------------------------------------------------
# Threat Detector
# ---------------------------------------------------------------------------

class ThreatDetector:
    """Heuristic-based detection for common suspicious network activity."""

    PORT_SCAN_THRESHOLD = 25          # unique ports from one source
    SPIKE_WINDOW = 5.0                # seconds
    SPIKE_THRESHOLD_PPS = 1000        # packets/sec in window

    def __init__(self, stats: TrafficStats):
        self.stats = stats

    def check_port_scan(self, src_ip: str, dst_port: int) -> Optional[Dict[str, Any]]:
        tracker = self.stats._port_scan_tracker
        tracker[src_ip].add(dst_port)
        count = len(tracker[src_ip])
        if count == self.PORT_SCAN_THRESHOLD:
            alert = {
                "timestamp": timestamp_now(),
                "type": "PORT_SCAN",
                "severity": "HIGH",
                "source": src_ip,
                "detail": f"{count} unique destination ports probed",
            }
            self.stats.alerts.append(alert)
            return alert
        return None

    def check_traffic_spike(self) -> Optional[Dict[str, Any]]:
        now = time.time()
        self.stats._window_packets.append(now)
        # Prune old timestamps
        cutoff = now - self.SPIKE_WINDOW
        self.stats._window_packets = [
            t for t in self.stats._window_packets if t > cutoff
        ]
        pps = len(self.stats._window_packets) / self.SPIKE_WINDOW
        if pps > self.SPIKE_THRESHOLD_PPS:
            alert = {
                "timestamp": timestamp_now(),
                "type": "TRAFFIC_SPIKE",
                "severity": "MEDIUM",
                "source": "N/A",
                "detail": f"Traffic spike detected: {pps:.0f} packets/sec",
            }
            # Only alert once per spike (cooldown via clearing)
            self.stats._window_packets.clear()
            self.stats.alerts.append(alert)
            return alert
        return None


# ---------------------------------------------------------------------------
# Packet Analyzer (core engine)
# ---------------------------------------------------------------------------

class PacketAnalyzer:
    """Processes individual packets, updates stats, and runs detections."""

    def __init__(self, stats: TrafficStats, detector: ThreatDetector, verbose: bool = False):
        self.stats = stats
        self.detector = detector
        self.verbose = verbose

    def process(self, packet) -> None:
        self.stats.total_packets += 1
        self.stats.total_bytes += len(packet)

        # --- Layer 3 classification ---
        src_ip = dst_ip = None
        if IP in packet:
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            self.stats.src_ip_counts[src_ip] += 1
            self.stats.dst_ip_counts[dst_ip] += 1
            flow = f"{src_ip} -> {dst_ip}"
            self.stats.src_dst_bytes[flow] += len(packet)

        # --- Protocol tagging ---
        proto = self._classify_protocol(packet)
        self.stats.protocol_counts[proto] += 1

        # --- DNS logging ---
        if packet.haslayer(DNS) and packet.haslayer(DNSQR):
            qname = packet[DNSQR].qname.decode(errors="ignore").rstrip(".")
            self.stats.dns_queries.append({
                "timestamp": timestamp_now(),
                "source": src_ip or "unknown",
                "query": qname,
                "type": self._dns_type(packet[DNSQR].qtype),
            })
            if self.verbose:
                print(f"  {Fore.CYAN}[DNS]{Style.RESET_ALL} {src_ip} -> {qname}")

        # --- Threat detection ---
        if src_ip and (TCP in packet or UDP in packet):
            layer = packet[TCP] if TCP in packet else packet[UDP]
            dst_port = layer.dport
            alert = self.detector.check_port_scan(src_ip, dst_port)
            if alert:
                self._print_alert(alert)

        spike_alert = self.detector.check_traffic_spike()
        if spike_alert:
            self._print_alert(spike_alert)

        # --- Verbose per-packet line ---
        if self.verbose and src_ip:
            size = len(packet)
            print(
                f"  {Fore.WHITE}{proto:<6}{Style.RESET_ALL} "
                f"{src_ip:>15} -> {dst_ip:<15}  {size} bytes"
            )

    # -- Helpers ----------------------------------------------------------

    @staticmethod
    def _classify_protocol(packet) -> str:
        if packet.haslayer(DNS):
            return "DNS"
        if packet.haslayer(TCP):
            if packet.haslayer(Raw):
                payload = bytes(packet[Raw].load[:20])
                if payload[:4] in (b"GET ", b"POST", b"HTTP", b"PUT ", b"HEAD"):
                    return "HTTP"
            return "TCP"
        if packet.haslayer(UDP):
            return "UDP"
        if packet.haslayer(ICMP):
            return "ICMP"
        if packet.haslayer(ARP):
            return "ARP"
        return "OTHER"

    @staticmethod
    def _dns_type(qtype: int) -> str:
        mapping = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX",
                   16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}
        return mapping.get(qtype, str(qtype))

    @staticmethod
    def _print_alert(alert: Dict[str, Any]) -> None:
        severity = alert["severity"]
        color = {
            "CRITICAL": Fore.RED + Style.BRIGHT,
            "HIGH": Fore.RED,
            "MEDIUM": Fore.YELLOW,
            "LOW": Fore.BLUE,
        }.get(severity, Fore.WHITE)
        ts = alert["timestamp"]
        print(
            f"\n{color}[!] ALERT [{severity}] {alert['type']}: "
            f"{alert['detail']} (src: {alert['source']}){Style.RESET_ALL}\n"
        )


# ---------------------------------------------------------------------------
# Report exporter
# ---------------------------------------------------------------------------

class ReportExporter:
    """Serializes session data to a JSON report file."""

    @staticmethod
    def export(stats: TrafficStats, filepath: str) -> None:
        report = {
            "meta": {
                "generated_at": timestamp_now(),
                "duration_seconds": round(stats.elapsed, 2),
            },
            "summary": {
                "total_packets": stats.total_packets,
                "total_bytes": stats.total_bytes,
                "packets_per_sec": round(stats.packets_per_sec, 2),
                "bytes_per_sec": round(stats.bytes_per_sec, 2),
            },
            "protocols": dict(stats.protocol_counts),
            "top_sources": stats.top_talkers(15),
            "top_destinations": stats.top_destinations(15),
            "dns_queries": stats.dns_queries[-500:],   # cap at 500
            "alerts": stats.alerts,
        }
        with open(filepath, "w") as fh:
            json.dump(report, fh, indent=2, default=str)


# ---------------------------------------------------------------------------
# Capture session
# ---------------------------------------------------------------------------

class CaptureSession:
    """Orchestrates a full capture run: setup, sniff, teardown, report."""

    def __init__(self, args: argparse.Namespace):
        self.interface: str = args.interface
        self.count: int = args.count
        self.timeout: int = args.timeout
        self.bpf_filter: str = args.filter
        self.output: Optional[str] = args.output
        self.verbose: bool = args.verbose

        self.stats = TrafficStats()
        self.detector = ThreatDetector(self.stats)
        self.analyzer = PacketAnalyzer(self.stats, self.detector, verbose=self.verbose)
        self._stop = False

    # -- Public API -------------------------------------------------------

    def run(self) -> None:
        self._register_signals()
        self._print_banner()

        sniff_kwargs: Dict[str, Any] = {
            "prn": self.analyzer.process,
            "store": False,
            "iface": self.interface,
        }
        if self.count:
            sniff_kwargs["count"] = self.count
        if self.timeout:
            sniff_kwargs["timeout"] = self.timeout
        if self.bpf_filter:
            sniff_kwargs["filter"] = self.bpf_filter

        try:
            sniff(**sniff_kwargs)
        except PermissionError:
            print(f"\n{Fore.RED}[!] Permission denied. Run with sudo.{Style.RESET_ALL}")
            sys.exit(1)
        except OSError as exc:
            print(f"\n{Fore.RED}[!] Capture error: {exc}{Style.RESET_ALL}")
            sys.exit(1)

        self._print_summary()

        if self.output:
            ReportExporter.export(self.stats, self.output)
            print(f"\n{Fore.GREEN}[+] Report saved to {self.output}{Style.RESET_ALL}")

    # -- Internals --------------------------------------------------------

    def _register_signals(self) -> None:
        def _handler(sig, frame):
            self._stop = True
            print(f"\n{Fore.YELLOW}[*] Stopping capture...{Style.RESET_ALL}")
        signal.signal(signal.SIGINT, _handler)

    def _print_banner(self) -> None:
        print(f"\n{Fore.CYAN}{Style.BRIGHT}")
        print("=" * 60)
        print("  Network Traffic Analyzer")
        print("=" * 60)
        print(f"{Style.RESET_ALL}")
        print(f"  Interface : {Fore.GREEN}{self.interface}{Style.RESET_ALL}")
        if self.timeout:
            print(f"  Timeout   : {self.timeout}s")
        if self.count:
            print(f"  Max pkts  : {self.count}")
        if self.bpf_filter:
            print(f"  BPF filter: {self.bpf_filter}")
        if self.output:
            print(f"  Output    : {self.output}")
        print(f"  Started   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"\n{Fore.YELLOW}[*] Capturing... press Ctrl+C to stop{Style.RESET_ALL}\n")

    def _print_summary(self) -> None:
        s = self.stats
        print(f"\n{Fore.CYAN}{Style.BRIGHT}")
        print("=" * 60)
        print("  Capture Summary")
        print("=" * 60)
        print(f"{Style.RESET_ALL}")
        print(f"  Duration      : {s.elapsed:.1f}s")
        print(f"  Total packets : {s.total_packets:,}")
        print(f"  Total bytes   : {fmt_bytes(s.total_bytes)}")
        print(f"  Avg rate      : {s.packets_per_sec:.1f} pkt/s  |  {fmt_bytes(int(s.bytes_per_sec))}/s")

        # Protocol breakdown
        if s.protocol_counts:
            print(f"\n  {Style.BRIGHT}Protocol Breakdown{Style.RESET_ALL}")
            print(f"  {'Protocol':<10} {'Packets':>10} {'Percent':>10}")
            print(f"  {'-'*10} {'-'*10} {'-'*10}")
            total = max(s.total_packets, 1)
            for proto, count in sorted(s.protocol_counts.items(), key=lambda x: x[1], reverse=True):
                pct = count / total * 100
                print(f"  {proto:<10} {count:>10,} {pct:>9.1f}%")

        # Top talkers
        talkers = s.top_talkers(5)
        if talkers:
            print(f"\n  {Style.BRIGHT}Top Sources{Style.RESET_ALL}")
            print(f"  {'IP Address':<20} {'Packets':>10}")
            print(f"  {'-'*20} {'-'*10}")
            for ip, count in talkers:
                print(f"  {ip:<20} {count:>10,}")

        # Top destinations
        dests = s.top_destinations(5)
        if dests:
            print(f"\n  {Style.BRIGHT}Top Destinations{Style.RESET_ALL}")
            print(f"  {'IP Address':<20} {'Packets':>10}")
            print(f"  {'-'*20} {'-'*10}")
            for ip, count in dests:
                print(f"  {ip:<20} {count:>10,}")

        # DNS queries
        if s.dns_queries:
            print(f"\n  {Style.BRIGHT}DNS Queries ({len(s.dns_queries)} total){Style.RESET_ALL}")
            seen = []
            for q in s.dns_queries[-10:]:
                line = f"  {q['source']:<16} {q['type']:<6} {q['query']}"
                if line not in seen:
                    seen.append(line)
                    print(line)

        # Alerts
        if s.alerts:
            print(f"\n  {Fore.RED}{Style.BRIGHT}Security Alerts ({len(s.alerts)}){Style.RESET_ALL}")
            for a in s.alerts:
                print(f"  [{a['severity']}] {a['type']}: {a['detail']} (src: {a['source']})")

        print()


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="analyzer",
        description="Network Traffic Analyzer -- real-time capture, protocol analysis, and threat detection.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sudo python3 analyzer.py --interface eth0 --timeout 30 --output report.json\n"
            "  sudo python3 analyzer.py -i wlan0 -c 1000 --verbose\n"
            "  sudo python3 analyzer.py -i eth0 --filter 'tcp port 80' -t 60\n"
        ),
    )
    parser.add_argument(
        "-i", "--interface",
        default=conf.iface if hasattr(conf, "iface") else "eth0",
        help="Network interface to capture on (default: %(default)s)",
    )
    parser.add_argument(
        "-c", "--count",
        type=int, default=0,
        help="Stop after capturing N packets (0 = unlimited)",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=int, default=0,
        help="Stop after N seconds (0 = unlimited)",
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Path for JSON report output",
    )
    parser.add_argument(
        "-f", "--filter",
        default=None,
        help="BPF filter expression (e.g. 'tcp port 80')",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Print each packet as it is captured",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List available network interfaces and exit",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.list_interfaces:
        print(f"\n{Fore.CYAN}Available interfaces:{Style.RESET_ALL}")
        for iface in get_if_list():
            print(f"  - {iface}")
        print()
        return

    session = CaptureSession(args)
    session.run()


if __name__ == "__main__":
    main()
