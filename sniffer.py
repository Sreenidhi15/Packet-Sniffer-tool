import socket
import struct
import textwrap

# ─────────────────────────────────────────
#  ETHERNET
# ─────────────────────────────────────────

def ethernet_frame(data):
    dst_mac, src_mac, proto = struct.unpack('! 6s 6s H', data[:14])
    return get_mac(dst_mac), get_mac(src_mac), socket.ntohs(proto), data[14:]

def get_mac(raw):
    return ':'.join('{:02x}'.format(b) for b in raw).upper()

# ─────────────────────────────────────────
#  IPv4
# ─────────────────────────────────────────

def ipv4_packet(data):
    version_ihl = data[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 15) * 4
    ttl, proto, src, dst = struct.unpack('! 8x B B 2x 4s 4s', data[:20])
    return version, ihl, ttl, proto, ipv4_str(src), ipv4_str(dst), data[ihl:]

def ipv4_str(addr):
    return '.'.join(map(str, addr))

# ─────────────────────────────────────────
#  IPv6
# ─────────────────────────────────────────

def ipv6_packet(data):
    vtf, payload_len, next_header, hop_limit = struct.unpack('! I H B B', data[:8])
    version = (vtf >> 28) & 0xF
    traffic_class = (vtf >> 20) & 0xFF
    flow_label = vtf & 0xFFFFF
    src = ipv6_str(data[8:24])
    dst = ipv6_str(data[24:40])
    return version, traffic_class, flow_label, payload_len, next_header, hop_limit, src, dst, data[40:]

def ipv6_str(addr):
    return ':'.join('{:02x}{:02x}'.format(addr[i], addr[i+1]) for i in range(0, 16, 2))

# ─────────────────────────────────────────
#  ARP
# ─────────────────────────────────────────

def arp_packet(data):
    hw_type, proto_type, hw_size, proto_size, opcode = struct.unpack('! H H B B H', data[:8])
    sender_mac = get_mac(data[8:14])
    sender_ip  = ipv4_str(data[14:18])
    target_mac = get_mac(data[18:24])
    target_ip  = ipv4_str(data[24:28])
    op_str = 'Request' if opcode == 1 else 'Reply' if opcode == 2 else f'Unknown({opcode})'
    return op_str, sender_mac, sender_ip, target_mac, target_ip

# ─────────────────────────────────────────
#  ICMP (v4)
# ─────────────────────────────────────────

ICMP_TYPES = {
    0:  'Echo Reply',
    3:  'Destination Unreachable',
    5:  'Redirect',
    8:  'Echo Request',
    11: 'Time Exceeded',
    12: 'Parameter Problem',
}

def icmp_packet(data):
    icmp_type, code, checksum = struct.unpack('! B B H', data[:4])
    type_str = ICMP_TYPES.get(icmp_type, f'Type {icmp_type}')
    return icmp_type, type_str, code, checksum, data[4:]

# ─────────────────────────────────────────
#  ICMPv6
# ─────────────────────────────────────────

ICMPV6_TYPES = {
    1:   'Destination Unreachable',
    2:   'Packet Too Big',
    3:   'Time Exceeded',
    4:   'Parameter Problem',
    128: 'Echo Request',
    129: 'Echo Reply',
    133: 'Router Solicitation',
    134: 'Router Advertisement',
    135: 'Neighbor Solicitation',
    136: 'Neighbor Advertisement',
}

def icmpv6_packet(data):
    icmp_type, code, checksum = struct.unpack('! B B H', data[:4])
    type_str = ICMPV6_TYPES.get(icmp_type, f'Type {icmp_type}')
    return icmp_type, type_str, code, checksum, data[4:]

# ─────────────────────────────────────────
#  TCP
# ─────────────────────────────────────────

def tcp_segment(data):
    src_port, dst_port, seq, ack, offset_flags = struct.unpack('! H H L L H', data[:14])
    offset = (offset_flags >> 12) * 4
    flags = {
        'URG': bool(offset_flags & 0x020),
        'ACK': bool(offset_flags & 0x010),
        'PSH': bool(offset_flags & 0x008),
        'RST': bool(offset_flags & 0x004),
        'SYN': bool(offset_flags & 0x002),
        'FIN': bool(offset_flags & 0x001),
    }
    flag_str = ' '.join(f for f, v in flags.items() if v) or 'NONE'
    return src_port, dst_port, seq, ack, flag_str, data[offset:]

# ─────────────────────────────────────────
#  UDP
# ─────────────────────────────────────────

def udp_segment(data):
    src_port, dst_port, length = struct.unpack('! H H H', data[:6])
    return src_port, dst_port, length, data[8:]

# ─────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────

def fmt(prefix, data, size=80):
    size -= len(prefix)
    if isinstance(data, bytes):
        s = ''.join(r'\x{:02x}'.format(b) for b in data)
        if size % 2:
            size -= 1
    else:
        s = data
    return '\n'.join(prefix + line for line in textwrap.wrap(s, size))

def handle_transport(proto, data, indent='\t\t'):
    if proto == 1:
        icmp_type, type_str, code, checksum, payload = icmp_packet(data)
        print(f'{indent}- ICMP:')
        print(f'{indent}\t- Type: {icmp_type} ({type_str}), Code: {code}, Checksum: {checksum}')
        if payload:
            print(f'{indent}\t- Data:')
            print(fmt(indent + '\t\t', payload))
    elif proto == 6:
        src_port, dst_port, seq, ack, flags, payload = tcp_segment(data)
        print(f'{indent}- TCP Segment:')
        print(f'{indent}\t- Src Port: {src_port}  ->  Dst Port: {dst_port}')
        print(f'{indent}\t- Seq: {seq}, Ack: {ack}')
        print(f'{indent}\t- Flags: [{flags}]')
        if payload:
            print(f'{indent}\t- Data:')
            print(fmt(indent + '\t\t', payload))
    elif proto == 17:
        src_port, dst_port, length, payload = udp_segment(data)
        print(f'{indent}- UDP Segment:')
        print(f'{indent}\t- Src Port: {src_port}  ->  Dst Port: {dst_port}, Length: {length}')
        if payload:
            print(f'{indent}\t- Data:')
            print(fmt(indent + '\t\t', payload))
    elif proto == 58:
        icmp_type, type_str, code, checksum, payload = icmpv6_packet(data)
        print(f'{indent}- ICMPv6:')
        print(f'{indent}\t- Type: {icmp_type} ({type_str}), Code: {code}, Checksum: {checksum}')
        if payload:
            print(f'{indent}\t- Data:')
            print(fmt(indent + '\t\t', payload))
    else:
        print(f'{indent}- Protocol {proto}: (unsupported, {len(data)} bytes)')

# ─────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────

def main():
    print("Packet Sniffer Started -- Press Ctrl+C to stop\n")
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    sock.bind(("eth0", 0))  # Bind to real network interface

    try:
        while True:
            raw, _ = sock.recvfrom(65536)
            dst_mac, src_mac, eth_proto, data = ethernet_frame(raw)

            print('=' * 70)
            print(f'[Ethernet]  {src_mac}  ->  {dst_mac}')

            if eth_proto == 0x0800:
                version, ihl, ttl, proto, src_ip, dst_ip, data = ipv4_packet(data)
                print(f'\t[IPv4]  {src_ip}  ->  {dst_ip}')
                print(f'\t\tVersion: {version}  |  TTL: {ttl}  |  Header: {ihl}B  |  Protocol: {proto}')
                handle_transport(proto, data)

            elif eth_proto == 0x86DD:
                version, tc, flow, plen, next_hdr, hop, src_ip, dst_ip, data = ipv6_packet(data)
                print(f'\t[IPv6]  {src_ip}  ->  {dst_ip}')
                print(f'\t\tVersion: {version}  |  Hop Limit: {hop}  |  Flow: {flow}  |  Next Header: {next_hdr}')
                handle_transport(next_hdr, data)

            elif eth_proto == 0x0806:
                op, s_mac, s_ip, t_mac, t_ip = arp_packet(data)
                print(f'\t[ARP]  Operation: {op}')
                print(f'\t\tSender: {s_mac}  ({s_ip})')
                print(f'\t\tTarget: {t_mac}  ({t_ip})')

            else:
                print(f'\t[Other]  EtherType: 0x{eth_proto:04x}  ({len(data)} bytes)')

    except KeyboardInterrupt:
        print("\n\n[!] Sniffer stopped.")

if __name__ == "__main__":
    main()
