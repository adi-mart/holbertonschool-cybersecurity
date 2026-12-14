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

    parser.add_argument(
        "-w", "--write",
        help="Write captured packets to a pcap file"
    )

    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose output"
    )

    return parser.parse_args()


def packet_handler(packet):
    if packet.haslayer("IP"):
        src = packet["IP"].src
        dst = packet["IP"].dst

        if packet.haslayer("TCP"):
            sport = packet["TCP"].sport
            dport = packet["TCP"].dport
            flags = packet["TCP"].flags
            print(f"[TCP] {src}:{sport} -> {dst}:{dport} | Flags: {flags}")
        elif packet.haslayer("UDP"):
            print(f"[UDP] {src} -> {dst}")
        elif packet.haslayer("ICMP"):
            print(f"[ICMP] {src} -> {dst}")


def main():
    args = parse_args()
    writer = None

    if args.write:
        from scapy.utils import PcapWriter

        writer = PcapWriter(args.write, append=True, sync=False)

    if args.verbose:
        from scapy.all import hexdump

    def handle(packet):
        if writer:
            writer.write(packet)
        if callable(getattr(packet, "haslayer", None)):
            packet_handler(packet)
        if args.verbose:
            hexdump(packet)

    try:
        sniff(
            iface=args.interface,
            filter=args.filter,
            prn=handle,
            store=False
        )
    except KeyboardInterrupt:
        print("[INFO] Stopping capture...")
    finally:
        if writer:
            writer.close()


if __name__ == "__main__":
    main()
