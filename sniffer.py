#!/usr/bin/env python3
import socket
import struct

# ---------------------------
# Helpers
# ---------------------------

def format_mac(raw_mac: bytes) -> str:
    return ':'.join(f'{b:02x}' for b in raw_mac).upper()

def format_ipv4(raw_ip: bytes) -> str:
    return '.'.join(map(str, raw_ip))

# ---------------------------
# Task 2: Ethernet parsing
# ---------------------------

def ethernet_dissect(ethernet_data: bytes):
    """
    Dissects the Ethernet frame header (14 bytes).
    Extracts Destination MAC, Source MAC, and the EtherType/Protocol.
    """
    # ! = network byte order (big endian)
    # 6s = 6 bytes for Destination MAC
    # 6s = 6 bytes for Source MAC
    # H = 2-byte unsigned short for EtherType
    dest_mac, src_mac, ethertype = struct.unpack('!6s6sH', ethernet_data[:14])

    return {
        'Destination MAC': format_mac(dest_mac),
        'Source MAC': format_mac(src_mac),
        # Ethertype identifies the protocol encapsulated in the payload (e.g., 0x0800 for IPv4)
        'Ethertype': ethertype,
        'Data': ethernet_data[14:]
    }

# ---------------------------
# Task 3: IPv4 parsing
# ---------------------------

def ipv4_dissect(ip_data: bytes):
    """
    Dissects the IPv4 header (minimum 20 bytes).
    Extracts version, header length, protocol, and IP addresses.
    """
    # !BBHHHBBH4s4s matches the standard IPv4 header fields
    version_ihl, tos, total_length, identification, flags_offset, ttl, protocol, checksum, src, dst = \
        struct.unpack('!BBHHHBBH4s4s', ip_data[:20])

    # Version is the first 4 bits; IHL (Internet Header Length) is the next 4 bits.
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4  # IHL represents length in 32-bit words, so multiply by 4 for bytes

    return {
        'Version': version,
        'Header Length': ihl,
        'TOS': tos,
        'Total Length': total_length,
        'ID': identification,
        'TTL': ttl,
        'Protocol': protocol,  # 1=ICMP, 6=TCP, 17=UDP
        'Checksum': checksum,
        'Source IP': format_ipv4(src),
        'Destination IP': format_ipv4(dst),
        'Data': ip_data[ihl:]  # Payload starts after the header length (IHL)
    }

# ---------------------------
# Task 4: TCP / UDP parsing
# ---------------------------

def tcp_dissect(transport_data: bytes):
    """
    Dissects the TCP header (minimum 20 bytes).
    Extracts ports, sequence/ack numbers, flags, and header length.
    """
    # HHLLH extracts ports (2B each), sequence (4B), ack (4B), and offset/flags (2B)
    src_port, dest_port, sequence, acknowledgement, offset_reserved_flags = struct.unpack('!HHLLH', transport_data[:14])

    # Data offset (header length) is the top 4 bits of offset_reserved_flags.
    # It counts 32-bit words, so we multiply by 4 to get bytes.
    tcp_header_length = (offset_reserved_flags >> 12) * 4

    # Extract the 9 bits of TCP flags.
    flags = offset_reserved_flags & 0x01FF
    flag_status = {
        'NS':  bool(flags & 0x100),
        'CWR': bool(flags & 0x080),
        'ECE': bool(flags & 0x040),
        'URG': bool(flags & 0x020),
        'ACK': bool(flags & 0x010),
        'PSH': bool(flags & 0x008),
        'RST': bool(flags & 0x004),
        'SYN': bool(flags & 0x002),
        'FIN': bool(flags & 0x001),
    }

    return {
        'Source Port': src_port,
        'Destination Port': dest_port,
        'Sequence Number': sequence,
        'Acknowledgment Number': acknowledgement,
        'Header Length': tcp_header_length,
        'Flags': flag_status,
        'Payload': transport_data[tcp_header_length:]
    }

def udp_dissect(data: bytes):
    """
    Dissects the UDP header (8 bytes).
    Extracts ports and length.
    """
    # UDP header is 8 bytes: src port (2), dst port (2), length (2), checksum (2)
    src_port, dest_port, length, checksum = struct.unpack('!HHHH', data[:8])
    return {
        'Source Port': src_port,
        'Destination Port': dest_port,
        'Length': length,
        'Checksum': checksum,
        'Payload': data[8:]
    }

# ---------------------------
# Task 5: ICMP parsing
# ---------------------------

def icmp_dissect(icmp_data: bytes):
    """
    Dissects the ICMP header (4 bytes for core fields).
    Extracts type, code, and checksum.
    """
    # !BBH = Type (1B), Code (1B), Checksum (2B)
    icmp_type, icmp_code, checksum = struct.unpack('!BBH', icmp_data[:4])
    return {
        'Type': icmp_type,
        'Code': icmp_code,
        'Checksum': checksum,
        'Payload': icmp_data[4:]
    }

# ---------------------------
# Task 6: HTTP parsing
# ---------------------------

def parse_http(data: bytes):
    """
    Attempts to decode binary data as UTF-8 string to identify HTTP text.
    Returns the string if it looks like an HTTP request or response.
    """
    try:
        text = data.decode('utf-8', errors='strict')
        # Check for HTTP markers to avoid printing random garbage text
        if "HTTP" in text or text.startswith(("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ")):
            return {'HTTP Data': text}
        return None
    except UnicodeDecodeError:
        return None

# ---------------------------
# Task 7: DNS parsing (header only)
# ---------------------------

def parse_dns(data: bytes):
    """
    Dissects the DNS header (12 bytes).
    Extracts the Transaction ID and record counts.
    """
    try:
        # !HHHHHH extracts ID, Flags, and 4 count fields (Questions, Answer, Authority, Additional)
        transaction_id, flags, questions, answer_rrs, authority_rrs, additional_rrs = struct.unpack('!HHHHHH', data[:12])
        return {
            'Transaction ID': transaction_id,
            'Flags': flags,
            'Questions': questions,
            'Answer RRs': answer_rrs,
            'Authority RRs': authority_rrs,
            'Additional RRs': additional_rrs
        }
    except struct.error:
        # Data might be shorter than 12 bytes
        return None

# ---------------------------
# Main loop: Task 1 capture + integrate Tasks 2–7
# ---------------------------

def main():
    # 0x0003 = ETH_P_ALL (capture all Ethernet protocols)
    packets = socket.socket(socket.PF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))

    print("Sniffer started. Press Ctrl+C to stop.\n")

    while True:
        raw_data, address = packets.recvfrom(65536)

        # Task 2: Ethernet
        eth_info = ethernet_dissect(raw_data)
        print(f"[ETH] {eth_info['Source MAC']} -> {eth_info['Destination MAC']}  Ethertype=0x{eth_info['Ethertype']:04x}")

        # Task 3: IPv4 only (0x0800)
        if eth_info['Ethertype'] == 0x0800:
            ip_info = ipv4_dissect(eth_info['Data'])
            print(f"  [IP ] {ip_info['Source IP']} -> {ip_info['Destination IP']}  Proto={ip_info['Protocol']}  TTL={ip_info['TTL']}")

            # Task 4: TCP
            if ip_info['Protocol'] == 6 and len(ip_info['Data']) >= 20:
                tcp_info = tcp_dissect(ip_info['Data'])
                print(f"  [TCP] {tcp_info['Source Port']} -> {tcp_info['Destination Port']}  HLen={tcp_info['Header Length']}")
                print("       Flags: " + " ".join([f"{k}={'1' if v else '0'}" for k, v in tcp_info['Flags'].items()]))

                # Task 6: HTTP (port 80)
                if tcp_info['Source Port'] == 80 or tcp_info['Destination Port'] == 80:
                    http_info = parse_http(tcp_info['Payload'])
                    if http_info:
                        snippet = http_info['HTTP Data'][:200].replace("\r", "\\r").replace("\n", "\\n")
                        print(f"       [HTTP] {snippet}")

            # Task 4: UDP
            elif ip_info['Protocol'] == 17 and len(ip_info['Data']) >= 8:
                udp_info = udp_dissect(ip_info['Data'])
                print(f"  [UDP] {udp_info['Source Port']} -> {udp_info['Destination Port']}  Len={udp_info['Length']}")

                # Task 7: DNS (port 53)
                if udp_info['Source Port'] == 53 or udp_info['Destination Port'] == 53:
                    dns_info = parse_dns(udp_info['Payload'])
                    if dns_info:
                        print("       [DNS] " + ", ".join([f"{k}={v}" for k, v in dns_info.items()]))

            # Task 5: ICMP
            elif ip_info['Protocol'] == 1 and len(ip_info['Data']) >= 4:
                icmp_info = icmp_dissect(ip_info['Data'])
                print(f"  [ICMP] Type={icmp_info['Type']} Code={icmp_info['Code']} Checksum={icmp_info['Checksum']}")

        print("")  # blank line between packets

if __name__ == "__main__":
    main()