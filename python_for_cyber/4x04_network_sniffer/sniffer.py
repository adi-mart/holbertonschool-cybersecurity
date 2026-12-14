#!/usr/bin/env python3
from scapy.all import sniff
import argparse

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
        sniff(iface = args.interface, filter=args.filter, prn=packet_handler)
    except KeyboardInterrupt:
        print("[INFO] Stopping capture...")


if __name__ == "__main__":
    main()
