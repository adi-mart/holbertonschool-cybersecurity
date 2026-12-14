#!/usr/bin/env python3
"""Simple network sniffer built on Scapy."""
import argparse
from scapy.all import sniff

try:
    from scapy.all import PcapWriter, hexdump
except ImportError:
    PcapWriter = None
    hexdump = None


class Sniffer:
    """Capture, analyse and save network packets."""

    def __init__(self, interface, filter_str, output_file, verbose=False):
        self.interface = interface
        self.filter_str = filter_str
        self.output_file = output_file
        self.verbose = verbose

        self.writer = None
        if self.output_file:
            self.writer = PcapWriter(
                self.output_file,
                append=True,
                sync=False
            )

    def start(self):
        """Start packet capture."""
        try:
            sniff(
                iface=self.interface,
                filter=self.filter_str,
                prn=self._process_packet,
                store=False
            )
        except KeyboardInterrupt:
            print("[INFO] Stopping capture...")
        finally:
            if self.writer:
                self.writer.close()

    def _has_layer(self, packet, layer):
        """Return True if the packet contains the given layer."""
        haslayer = getattr(packet, "haslayer", None)
        if not callable(haslayer):
            return False

        try:
            return haslayer(layer)
        except TypeError:
            return False

    def _process_packet(self, packet):
        """Process, display and optionally save a packet."""
        if self.writer:
            self.writer.write(packet)

        if self._has_layer(packet, "IP"):
            src = packet["IP"].src
            dst = packet["IP"].dst

            if self._has_layer(packet, "TCP"):
                sport = packet["TCP"].sport
                dport = packet["TCP"].dport
                flags = packet["TCP"].flags
                print(
                    f"[TCP] {src}:{sport} -> {dst}:{dport} "
                    f"| Flags: {flags}"
                )
            elif self._has_layer(packet, "UDP"):
                print(f"[UDP] {src} -> {dst}")
            elif self._has_layer(packet, "ICMP"):
                print(f"[ICMP] {src} -> {dst}")
        else:
            summary = getattr(packet, "summary", None)
            if callable(summary):
                print(summary())

        if self.verbose and hexdump:
            hexdump(packet)


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="A simple network sniffer"
    )

    parser.add_argument(
        "-i", "--interface",
        help="Network interface to sniff on"
    )

    parser.add_argument(
        "-f", "--filter",
        dest="filter_str",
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


def main():
    """Initialize and start the sniffer."""
    args = parse_args()

    sniffer = Sniffer(
        interface=args.interface,
        filter_str=args.filter_str,
        output_file=args.write,
        verbose=args.verbose
    )

    sniffer.start()


if __name__ == "__main__":
    main()
