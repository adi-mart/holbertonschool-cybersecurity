#!/usr/bin/env python3
from scapy.all import sniff
import argparse
from scapy.utils import PcapWriter


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="A simple network sniffer"
    )

    parser.add_argument(
        "-i", "--interface",
        help="Network interface to sniff on"
    )

    parser.add_argument(
        "-f", "--filter",
        help="BPF filter to apply"
    )

    parser.add_argument(
        "-w", "--write",
        help="Write captured packets to a pcap file"
    )

    return parser.parse_args()


def packet_handler(packet):
    from scapy.all import ICMP, IP, TCP, UDP

    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst

        if packet.haslayer(TCP):
            sport = packet[TCP].sport
            dport = packet[TCP].dport
            flags = packet[TCP].flags
            print(f"[TCP] {src}:{sport} -> {dst}:{dport} | Flags: {flags}")
        elif packet.haslayer(UDP):
            print(f"[UDP] {src} -> {dst}")
        elif packet.haslayer(ICMP):
            print(f"[ICMP] {src} -> {dst}")


def main():
    args = parse_args()
    try:
        if args.write:
            with PcapWriter(args.write, append=True, sync=True) as pcap:
                def write_packet(packet):
                    pcap.write(packet)
                    packet_handler(packet)

                sniff(
                    iface=args.interface,
                    filter=args.filter,
                    prn=write_packet
                )
        else:
            sniff(
                iface=args.interface,
                filter=args.filter,
                prn=packet_handler
            )
    except KeyboardInterrupt:
        print("[INFO] Stopping capture...")


if __name__ == "__main__":
    main()
