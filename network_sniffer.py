import argparse
from datetime import datetime

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, IPv6, Raw, sniff, wrpcap

stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "ARP": 0, "OTHER": 0}


def format_payload(data, limit=80):
    """Bytes ko readable text banata hai; na parhne wale bytes '.' ban jate hain."""
    text = "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:limit])
    return text + ("..." if len(data) > limit else "")


def process_packet(packet):
    """Har captured packet ki maloomat nikal kar screen par dikhata hai."""
    proto, src, dst, info = "OTHER", "-", "-", ""

    if ARP in packet:
        proto = "ARP"
        src, dst = packet[ARP].psrc, packet[ARP].pdst
        info = "Request (kis ke paas ye IP hai?)" if packet[ARP].op == 1 else "Reply"
    elif IP in packet or IPv6 in packet:
        layer = packet[IP] if IP in packet else packet[IPv6]
        src, dst = layer.src, layer.dst

        if TCP in packet:
            proto = "TCP"
            info = f"Port {packet[TCP].sport} -> {packet[TCP].dport} | Flags: {packet[TCP].flags}"
        elif UDP in packet:
            proto = "UDP"
            info = f"Port {packet[UDP].sport} -> {packet[UDP].dport}"
        elif ICMP in packet:
            proto = "ICMP"
            info = f"Type {packet[ICMP].type} | Code {packet[ICMP].code}"

        if DNS in packet and DNSQR in packet:
            name = packet[DNSQR].qname.decode(errors="replace")
            info += f" | DNS: {name}"

    stats[proto] += 1
    number = sum(stats.values())
    time = datetime.now().strftime("%H:%M:%S")

    print(f"\n[{number}] {time}  {proto}  ({len(packet)} bytes)")
    print(f"    Source      : {src}")
    print(f"    Destination : {dst}")
    if info:
        print(f"    Details     : {info}")
    if Raw in packet:
        print(f"    Payload     : {format_payload(bytes(packet[Raw].load))}")


def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer")
    parser.add_argument("-c", "--count", type=int, default=20, help="kitne packets (0 = Ctrl+C tak)")
    parser.add_argument("-f", "--filter", help='BPF filter, masalan "tcp", "udp port 53", "icmp"')
    parser.add_argument("-i", "--interface", help="network interface ka naam")
    parser.add_argument("-o", "--output", help="packets .pcap file mein save karein")
    args = parser.parse_args()

    print("Sniffing shuru... (rokne ke liye Ctrl+C)")

    options = {"prn": process_packet, "count": args.count, "store": bool(args.output)}
    if args.filter:
        options["filter"] = args.filter
    if args.interface:
        options["iface"] = args.interface

    try:
        packets = sniff(**options)
    except PermissionError:
        print("Error: Administrator (Windows) ya sudo (Linux) se chalayein.")
        return
    except Exception as error:
        print(f"Error: {error}")
        return

    if args.output and packets:
        wrpcap(args.output, packets)
        print(f"\nPackets save ho gaye: {args.output}")

    print("\n===== Summary =====")
    for name, total in stats.items():
        print(f"{name:6}: {total}")
    print(f"Total : {sum(stats.values())}")


if __name__ == "__main__":
    main()
