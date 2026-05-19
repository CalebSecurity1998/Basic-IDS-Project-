# Basic Intrusion Detection System (IDS)

A beginner-friendly Python IDS that monitors network traffic for suspicious activity and alerts the user when potential threats are detected.

## Features

- Live packet monitoring with Scapy
- Demo mode for testing without admin/root privileges
- Detects:
  - Port scanning behavior
  - Suspicious destination ports
  - Possible SYN flood behavior
  - ICMP ping flood behavior
  - Traffic from blocked IP addresses
- Console alerts
- JSONL alert log file
- Configurable rules in `rules.json`

## Project Structure

```text
basic-ids/
├── ids.py
├── rules.json
├── requirements.txt
├── alerts.log
└── README.md
```

## Install

```bash
pip install -r requirements.txt
```

## Run in Demo Mode

Use this first to confirm the IDS works:

```bash
python ids.py --demo
```

## Run Live IDS

Linux/macOS usually requires sudo:

```bash
sudo python ids.py
```

Windows usually requires running the terminal as Administrator and installing Npcap.

To monitor a specific interface:

```bash
sudo python ids.py --iface en0
```

Replace `en0` with your network interface name.

## How It Works

The IDS watches packets and tracks traffic patterns by source IP. If a source IP contacts too many different ports in a short time, the IDS raises a port scan alert. It also checks for suspicious ports, ICMP flood behavior, possible SYN flood behavior, and blocked IP addresses listed in `rules.json`.

## Example Alert

```text
[HIGH] Possible port scan from 192.168.1.50 - contacted 12 ports in 10 seconds
```

## Customize Rules

Edit `rules.json`:

```json
{
  "blocked_ips": ["10.10.10.10"],
  "suspicious_ports": [22, 23, 3389, 4444],
  "port_scan_threshold": 10,
  "scan_window_seconds": 10,
  "syn_threshold": 25,
  "icmp_threshold": 20
}
```

## Security+ Relevance

This project connects directly to Security+ topics such as network security monitoring, threat detection, indicators of compromise, alerting, intrusion detection, and incident response.
