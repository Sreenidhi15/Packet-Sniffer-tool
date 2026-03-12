# 🔍 Python Packet Sniffer

A low-level network packet sniffer built with raw sockets in Python. Captures live network traffic and parses Ethernet frames, IPv4 packets, and ICMP/TCP/UDP segments — printing structured, human-readable output to the terminal.

Built during a cybersecurity internship as a hands-on exercise in network protocol analysis.

---

## Features

- Captures raw Ethernet frames (MAC addresses, EtherType)
- Parses **IPv4** packets (version, TTL, protocol, source/destination IPs)
- Decodes **ICMP** packets (type, code, checksum)
- Decodes **TCP** segments (ports, sequence/acknowledgment numbers, flags)
- Decodes **UDP** segments (ports, length)
- Hex-dumps payload data with formatted multi-line output

---

## Requirements

- **Linux only** — uses `AF_PACKET` raw sockets (not available on Windows/macOS)
- Python 3.6+
- No external dependencies — uses only the standard library (`socket`, `struct`, `textwrap`)

---

## Usage

> **Root privileges required** to open raw sockets.

```bash
sudo python3 sniffer.py
```

### Sample Output

```
Ethernet Frame:
Destination: AA:BB:CC:DD:EE:FF, Source: 11:22:33:44:55:66, Protocol: 8
    - IPv4 Packet:
        - Version: 4, Header Length: 20, TTL: 64
Protocol: 6, Source: 192.168.1.5, Destination: 142.250.80.46
    - TCP Segment:
        - Source Port: 54321, Destination Port: 443
        - Sequence: 1234567890, Acknowledgment: 987654321
        - Flags: 16
        - Data:
            \x17\x03\x03\x00\x28...
```

---

## Protocol Support

| Layer | Protocol | Supported |
|-------|----------|-----------|
| Layer 2 | Ethernet | ✅ |
| Layer 3 | IPv4 | ✅ |
| Layer 4 | TCP | ✅ |
| Layer 4 | UDP | ✅ |
| Layer 4 | ICMP | ✅ |
| Layer 3 | IPv6 | ❌ (future) |
| Layer 4 | Other | Noted as unknown |

---

## How It Works

The sniffer opens a raw socket using `AF_PACKET` and `SOCK_RAW`, which receives all packets traversing the network interface at the Ethernet layer. Each captured frame is then parsed layer by layer using Python's `struct.unpack` with network byte order (`!`):

1. **Ethernet frame** — first 14 bytes contain destination MAC, source MAC, and EtherType
2. **IPv4 header** — 20 bytes minimum; IHL field determines actual length
3. **Transport layer** — protocol number in the IP header (1=ICMP, 6=TCP, 17=UDP) routes to the correct parser

---

## Disclaimer

This tool is intended for **educational and authorized use only**. Only run it on networks you own or have explicit permission to monitor. Unauthorized packet capture may violate computer fraud and wiretapping laws.

---

## Author

Sreenidhi Ramani — [LinkedIn](https://linkedin.com/in/sreenidhiramani/) · [GitHub](https://github.com/Sreenidhi15)
