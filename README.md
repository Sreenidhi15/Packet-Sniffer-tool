# 🔍 Python Packet Sniffer

A low-level network packet sniffer built with raw sockets in Python. Captures live network traffic and parses Ethernet frames, IPv4/IPv6 packets, ARP, and ICMP/ICMPv6/TCP/UDP segments — printing structured, human-readable output to the terminal.

Built during a cybersecurity internship as a hands-on exercise in network protocol analysis.

---

## Features

- Captures raw **Ethernet frames** (MAC addresses, EtherType)
- Parses **IPv4** packets (version, TTL, protocol, source/destination IPs)
- Parses **IPv6** packets (version, hop limit, flow label, next header)
- Decodes **ARP** packets (operation, sender/target MAC and IP)
- Decodes **ICMP** packets (type with human-readable names, code, checksum)
- Decodes **ICMPv6** packets (Neighbor Solicitation/Advertisement, Router messages, Echo)
- Decodes **TCP** segments (ports, sequence/acknowledgment numbers, decoded flags)
- Decodes **UDP** segments (ports, length)
- Hex-dumps payload data with formatted multi-line output
- Binds to a specific network interface (`eth0`) for accurate capture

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

To save output to a file while viewing it live:

```bash
sudo python3 sniffer.py | tee capture_output.txt
```

---

## Sample Output

```
Packet Sniffer Started -- Press Ctrl+C to stop

======================================================================
[Ethernet]  00:15:5D:29:7F:7C  ->  00:15:5D:06:04:F9
        [IPv4]  172.19.129.233  ->  8.8.8.8
                Version: 4  |  TTL: 64  |  Header: 20B  |  Protocol: 1
                - ICMP:
                        - Type: 8 (Echo Request), Code: 0, Checksum: 12345

======================================================================
[Ethernet]  00:15:5D:06:04:F9  ->  00:15:5D:29:7F:7C
        [IPv4]  8.8.8.8  ->  172.19.129.233
                Version: 4  |  TTL: 54  |  Header: 20B  |  Protocol: 6
                - TCP Segment:
                        - Src Port: 443  ->  Dst Port: 54321
                        - Seq: 1234567890, Ack: 987654321
                        - Flags: [ACK PSH]

======================================================================
[Ethernet]  00:15:5D:06:04:F9  ->  00:15:5D:29:7F:7C
        [ARP]  Operation: Request
                Sender: 00:15:5D:29:7F:7C  (172.19.129.233)
                Target: 00:00:00:00:00:00  (172.19.129.1)
```

---

## Protocol Support

| Layer   | Protocol | Supported |
|---------|----------|-----------|
| Layer 2 | Ethernet | ✅ |
| Layer 2 | ARP      | ✅ |
| Layer 3 | IPv4     | ✅ |
| Layer 3 | IPv6     | ✅ |
| Layer 4 | TCP      | ✅ |
| Layer 4 | UDP      | ✅ |
| Layer 4 | ICMP     | ✅ |
| Layer 4 | ICMPv6   | ✅ |

---

## How It Works

The sniffer opens a raw socket using `AF_PACKET` and `SOCK_RAW`, bound to `eth0`, which receives all packets traversing the network interface at the Ethernet layer. Each captured frame is parsed layer by layer using Python's `struct.unpack` with network byte order (`!`):

1. **Ethernet frame** — first 14 bytes contain destination MAC, source MAC, and EtherType
2. **IPv4 header** — 20 bytes minimum; IHL field determines actual length
3. **IPv6 header** — fixed 40 bytes; Next Header field routes to transport layer
4. **ARP** — parsed when EtherType is `0x0806`
5. **Transport layer** — protocol number routes to ICMP (1), TCP (6), UDP (17), or ICMPv6 (58)

---

## TCP Flags

TCP flags are decoded into human-readable format instead of raw numbers:

| Flag | Meaning |
|------|---------|
| SYN  | Connection initiation |
| ACK  | Acknowledgment |
| FIN  | Connection termination |
| RST  | Connection reset |
| PSH  | Push data immediately |
| URG  | Urgent data |

---

## Disclaimer

This tool is intended for **educational and authorized use only**. Only run it on networks you own or have explicit permission to monitor. Unauthorized packet capture may violate computer fraud and wiretapping laws.

---

## Author

Sreenidhi Ramani — [LinkedIn](https://linkedin.com/in/sreenidhiramani/) · [GitHub](https://github.com/Sreenidhi15)
