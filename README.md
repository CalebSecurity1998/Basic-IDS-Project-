# Basic Intrusion Detection System (IDS)

A beginner-friendly Python-based Intrusion Detection System (IDS) designed to monitor network traffic for suspicious behavior and alert users of potential threats in real time.

This project demonstrates foundational cybersecurity concepts including packet analysis, threat detection, traffic monitoring, and incident alerting using Python and Scapy.

---

## Features

* Real-time network packet monitoring
* Detects potential:

  * Port scans
  * SYN flood activity
  * ICMP flood behavior
  * Connections to suspicious ports
  * Traffic from blocked IPs
* Color-coded console alerts
* JSON-based alert logging
* Configurable detection rules
* Demo/testing mode included
* Lightweight and beginner-friendly

---

## Technologies Used

* Python 3
* Scapy
* Colorama

---

## Project Structure

```text
basic-ids/
├── ids.py
├── rules.json
├── alerts.log
├── requirements.txt
└── README.md
```

---

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/basic-ids.git
cd basic-ids
```

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Running the IDS

### Demo Mode (Recommended First)

Runs simulated malicious traffic to test detection features.

```bash
python ids.py --demo
```

---

### Live Monitoring Mode

Linux/macOS:

```bash
sudo python ids.py
```

Windows:

* Run terminal as Administrator
* Install Npcap if needed

Monitor a specific interface:

```bash
sudo python ids.py --iface en0
```

Replace `en0` with your actual network adapter.

---

## Detection Capabilities

### Port Scan Detection

Detects when a source IP attempts connections across many ports within a short time window.

### SYN Flood Detection

Monitors excessive TCP SYN packets that may indicate denial-of-service behavior.

### ICMP Flood Detection

Detects excessive ICMP echo requests (ping floods).

### Suspicious Port Detection

Alerts when traffic targets commonly abused ports such as:

* 22 (SSH)
* 23 (Telnet)
* 445 (SMB)
* 3389 (RDP)
* 4444 (Metasploit payloads)

### Blocked IP Monitoring

Flags traffic from known malicious or blocked IP addresses.

---

## Example Alert Output

```text
[HIGH] Possible port scan from 192.168.1.50 - contacted 12 ports in 10 seconds
```

---

## Configuration

Modify detection settings in `rules.json`:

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

---

## Educational Purpose

This project was created for educational and portfolio purposes to demonstrate:

* Network security monitoring
* Intrusion detection fundamentals
* Python cybersecurity scripting
* Threat analysis concepts
* Security operations workflows

---

## Security+ Relevance

This project aligns with several CompTIA Security+ objectives including:

* Threat detection and monitoring
* Network security concepts
* Indicators of compromise
* Incident response
* Security operations

---

## Future Improvements

Potential future upgrades:

* GUI dashboard
* Email/SMS alerting
* Machine learning anomaly detection
* GeoIP lookups
* Threat intelligence feeds
* Packet logging database
* Web-based monitoring interface

---

## Author

Caleb DeBari

GitHub: [GitHub Profile](https://github.com/CalebSecurity1998?utm_source=chatgpt.com)
