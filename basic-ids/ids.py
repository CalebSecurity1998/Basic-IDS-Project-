#!/usr/bin/env python3
"""
Basic Intrusion Detection System

This IDS monitors network traffic and alerts on suspicious behavior.

Educational project features:
- Port scan detection
- Suspicious port detection
- Blocked IP detection
- Possible SYN flood detection
- ICMP flood detection
- Demo traffic mode

Run demo:
    python ids.py --demo

Run live:
    sudo python ids.py
"""

import argparse
import json
import random
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

from colorama import Fore, Style, init

try:
    from scapy.all import IP, TCP, ICMP, sniff
except ImportError:
    IP = TCP = ICMP = sniff = None


init(autoreset=True)

RULES_FILE = Path("rules.json")
ALERT_LOG = Path("alerts.log")


class BasicIDS:
    def __init__(self, rules_path=RULES_FILE):
        self.rules = self.load_rules(rules_path)

        self.port_activity = defaultdict(lambda: deque())
        self.syn_activity = defaultdict(lambda: deque())
        self.icmp_activity = defaultdict(lambda: deque())

    def load_rules(self, rules_path):
        if not Path(rules_path).exists():
            raise FileNotFoundError(f"Missing rules file: {rules_path}")

        with open(rules_path, "r", encoding="utf-8") as file:
            return json.load(file)

    def log_alert(self, severity, message, details=None):
        alert = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "severity": severity,
            "message": message,
            "details": details or {}
        }

        color = {
            "LOW": Fore.CYAN,
            "MEDIUM": Fore.YELLOW,
            "HIGH": Fore.RED,
            "CRITICAL": Fore.MAGENTA
        }.get(severity, Fore.WHITE)

        print(f"{color}[{severity}] {message}{Style.RESET_ALL}")

        with open(ALERT_LOG, "a", encoding="utf-8") as file:
            file.write(json.dumps(alert) + "\n")

    def cleanup_old_events(self, events, window_seconds):
        now = time.time()
        while events and now - events[0] > window_seconds:
            events.popleft()

    def process_packet(self, packet):
        if IP is None:
            return

        if not packet.haslayer(IP):
            return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        self.check_blocked_ip(src_ip, dst_ip)

        if packet.haslayer(TCP):
            self.check_tcp(packet, src_ip, dst_ip)

        if packet.haslayer(ICMP):
            self.check_icmp(src_ip, dst_ip)

    def check_blocked_ip(self, src_ip, dst_ip):
        blocked_ips = set(self.rules.get("blocked_ips", []))

        if src_ip in blocked_ips:
            self.log_alert(
                "CRITICAL",
                f"Traffic detected from blocked IP {src_ip}",
                {"source_ip": src_ip, "destination_ip": dst_ip}
            )

    def check_tcp(self, packet, src_ip, dst_ip):
        tcp_layer = packet[TCP]
        dst_port = int(tcp_layer.dport)
        flags = str(tcp_layer.flags)

        suspicious_ports = set(self.rules.get("suspicious_ports", []))

        if dst_port in suspicious_ports:
            self.log_alert(
                "MEDIUM",
                f"Connection attempt to suspicious port {dst_port} from {src_ip}",
                {
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "destination_port": dst_port
                }
            )

        self.check_port_scan(src_ip, dst_port)
        self.check_syn_behavior(src_ip, flags)

    def check_port_scan(self, src_ip, dst_port):
        window = self.rules.get("scan_window_seconds", 10)
        threshold = self.rules.get("port_scan_threshold", 10)

        events = self.port_activity[src_ip]
        events.append((time.time(), dst_port))

        now = time.time()
        while events and now - events[0][0] > window:
            events.popleft()

        unique_ports = {port for _, port in events}

        if len(unique_ports) >= threshold:
            self.log_alert(
                "HIGH",
                f"Possible port scan from {src_ip} - contacted {len(unique_ports)} ports in {window} seconds",
                {"source_ip": src_ip, "unique_ports": sorted(unique_ports)}
            )
            events.clear()

    def check_syn_behavior(self, src_ip, flags):
        if "S" not in flags:
            return

        window = self.rules.get("scan_window_seconds", 10)
        threshold = self.rules.get("syn_threshold", 25)

        events = self.syn_activity[src_ip]
        events.append(time.time())
        self.cleanup_old_events(events, window)

        if len(events) >= threshold:
            self.log_alert(
                "HIGH",
                f"Possible SYN flood behavior from {src_ip} - {len(events)} SYN packets in {window} seconds",
                {"source_ip": src_ip, "syn_count": len(events)}
            )
            events.clear()

    def check_icmp(self, src_ip, dst_ip):
        window = self.rules.get("scan_window_seconds", 10)
        threshold = self.rules.get("icmp_threshold", 20)

        events = self.icmp_activity[src_ip]
        events.append(time.time())
        self.cleanup_old_events(events, window)

        if len(events) >= threshold:
            self.log_alert(
                "MEDIUM",
                f"Possible ICMP flood from {src_ip} to {dst_ip}",
                {"source_ip": src_ip, "destination_ip": dst_ip, "icmp_count": len(events)}
            )
            events.clear()

    def start_live_monitoring(self, iface=None):
        if sniff is None:
            raise ImportError("Scapy is not installed. Run: pip install -r requirements.txt")

        print(f"{Fore.GREEN}Starting Basic IDS live monitoring... Press Ctrl+C to stop.{Style.RESET_ALL}")

        sniff(
            iface=iface,
            prn=self.process_packet,
            store=False
        )

    def run_demo(self):
        if IP is None:
            raise ImportError("Scapy is not installed. Run: pip install -r requirements.txt")

        print(f"{Fore.GREEN}Running IDS demo mode...{Style.RESET_ALL}")

        normal_ip = "192.168.1.25"
        scanner_ip = "192.168.1.50"
        blocked_ip = self.rules.get("blocked_ips", ["10.10.10.10"])[0]
        target_ip = "192.168.1.100"

        demo_packets = []

        for _ in range(5):
            demo_packets.append(IP(src=normal_ip, dst=target_ip) / TCP(dport=443, flags="S"))

        for port in range(20, 35):
            demo_packets.append(IP(src=scanner_ip, dst=target_ip) / TCP(dport=port, flags="S"))

        demo_packets.append(IP(src=blocked_ip, dst=target_ip) / TCP(dport=4444, flags="S"))

        for _ in range(22):
            demo_packets.append(IP(src="192.168.1.77", dst=target_ip) / ICMP())

        random.shuffle(demo_packets)

        for packet in demo_packets:
            self.process_packet(packet)
            time.sleep(0.15)

        print(f"{Fore.GREEN}Demo complete. Check alerts.log for saved alerts.{Style.RESET_ALL}")


def parse_args():
    parser = argparse.ArgumentParser(description="Basic Python Intrusion Detection System")
    parser.add_argument("--iface", help="Network interface to monitor, such as eth0, wlan0, or en0")
    parser.add_argument("--demo", action="store_true", help="Run demo mode with simulated suspicious traffic")
    parser.add_argument("--rules", default=str(RULES_FILE), help="Path to rules JSON file")
    return parser.parse_args()


def main():
    args = parse_args()
    ids = BasicIDS(args.rules)

    try:
        if args.demo:
            ids.run_demo()
        else:
            ids.start_live_monitoring(args.iface)
    except KeyboardInterrupt:
        print(f"\n{Fore.GREEN}IDS stopped by user.{Style.RESET_ALL}")
    except PermissionError:
        print(f"{Fore.RED}Permission denied. Try running as Administrator or with sudo.{Style.RESET_ALL}")
    except Exception as error:
        print(f"{Fore.RED}Error: {error}{Style.RESET_ALL}")


if __name__ == "__main__":
    main()
