# Basic Network Sniffer

**CodeAlpha Cyber Security Internship - Task 1**

A Python tool that captures network packets using Scapy and displays useful information about them.

## Features
- Captures live network traffic
- Shows source and destination IP addresses
- Detects TCP, UDP, ICMP and ARP protocols
- Shows port numbers, TCP flags and DNS queries
- Displays packet payload
- Prints a protocol summary
- Can save packets to a .pcap file

## Requirements
- Python 3
- Scapy
- Npcap (for Windows)

## Installation
```
pip install scapy
```

## Usage
Run the terminal as Administrator.

| Command | Description |
|---|---|
| `python network_sniffer.py` | Capture 20 packets |
| `python network_sniffer.py -c 50` | Capture 50 packets |
| `python network_sniffer.py -c 6 -f "udp port 53"` | Capture DNS packets |
| `python network_sniffer.py -c 8 -f icmp` | Capture ping packets |
| `python network_sniffer.py -o capture.pcap` | Save packets to a file |

## Testing
- DNS test: `nslookup google.com`
- Ping test: `ping 8.8.8.8`

## What I Learned
- How data travels through a network
- The difference between TCP, UDP and ICMP
- How DNS works
- Why HTTPS payloads are encrypted

## Disclaimer
This tool is for educational purposes only. Use it only on your own network or with permission.
