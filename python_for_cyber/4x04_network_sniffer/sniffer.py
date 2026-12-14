#!/usr/bin/env python3
"""Simple network sniffer built on Scapy."""
import argparse
from scapy.all import sniff

try:
    from scapy.all import PcapWriter, hexdump
except ImportError:
    PcapWriter = None
    hexdump = None

try:
    from scapy.all import ICMP, IP, Raw, TCP, UDP
except ImportError:
    ICMP, IP, Raw, TCP, UDP = "ICMP", "IP", "Raw", "TCP", "UDP"


class PacketProcessor:
    """Base class for packet processors."""

    def process(self, packet):
        """Process a network packet."""
        raise NotImplementedError

    def _get_layer(self, packet, layer):
        """Return the given layer of the packet, or None if unavailable."""
        try:
            return packet[layer]
        except (KeyError, IndexError, TypeError, AttributeError):
            return None

    def search_payload(self, packet, search):
        """Print an alert if the search string is found in the payload."""
        if not search:
            return False

        haslayer = getattr(packet, "haslayer", None)
        if not callable(haslayer):
            return False

        try:
            if not haslayer(Raw):
                return False
        except TypeError:
            return False

        raw = self._get_layer(packet, Raw)
        load = getattr(raw, "load", b"")

        if isinstance(load, bytes):
            payload = load.decode("utf-8", errors="ignore")
        else:
            payload = str(load)

        if search in payload:
            print("[ALERT] Payload Match found!")
            return True
        return False


class TCPProcessor(PacketProcessor):
    """Process TCP packets."""

    def process(self, packet):
        """Process a TCP packet."""
        ip = self._get_layer(packet, IP)
        tcp = self._get_layer(packet, TCP)

        src = getattr(ip, "src", getattr(packet, "src", "?"))
        dst = getattr(ip, "dst", getattr(packet, "dst", "?"))
        sport = getattr(tcp, "sport", getattr(packet, "sport", "?"))
        dport = getattr(tcp, "dport", getattr(packet, "dport", "?"))
        flags = getattr(tcp, "flags", getattr(packet, "flags", "?"))
        print(f"[TCP] {src}:{sport} -> {dst}:{dport} | Flags: {flags}")


class UDPProcessor(PacketProcessor):
    """Process UDP packets."""

    def process(self, packet):
        """Process a UDP packet."""
        ip = self._get_layer(packet, IP)
        src = getattr(ip, "src", getattr(packet, "src", "?"))
        dst = getattr(ip, "dst", getattr(packet, "dst", "?"))
        print(f"[UDP] {src} -> {dst}")


class ICMPProcessor(PacketProcessor):
    """Process ICMP packets."""

    def process(self, packet):
        """Process an ICMP packet."""
        ip = self._get_layer(packet, IP)
        src = getattr(ip, "src", getattr(packet, "src", "?"))
        dst = getattr(ip, "dst", getattr(packet, "dst", "?"))
        print(f"[ICMP] {src} -> {dst}")


class Sniffer:
    """Capture, analyse and save network packets."""

    def __init__(self, interface, filter_str, output_file,
                 verbose=False, search=None):
        self.interface = interface
        self.filter_str = filter_str
        self.output_file = output_file
        self.verbose = verbose
        self.search = search
        self.payload_searcher = PacketProcessor()
        self.processors = {
            TCP: TCPProcessor(),
            UDP: UDPProcessor(),
            ICMP: ICMPProcessor()
        }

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

    def _print_summary(self, packet):
        """Print a one-line summary of the packet if available."""
        summary = getattr(packet, "summary", None)
        if callable(summary):
            print(summary())

    def _process_packet(self, packet):
        """Process, display and optionally save a packet."""
        if self.writer:
            self.writer.write(packet)

        if self._has_layer(packet, IP):
            for protocol, processor in self.processors.items():
                if self._has_layer(packet, protocol):
                    processor.process(packet)
                    break
            else:
                self._print_summary(packet)
        else:
            self._print_summary(packet)

        self.payload_searcher.search_payload(packet, self.search)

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

    parser.add_argument(
        "-s", "--search",
        help="String to search for in packet payloads"
    )

    return parser.parse_args()


def main():
    """Initialize and start the sniffer."""
    args = parse_args()

    sniffer = Sniffer(
        interface=args.interface,
        filter_str=args.filter_str,
        output_file=args.write,
        verbose=args.verbose,
        search=args.search
    )

    sniffer.start()


if __name__ == "__main__":
    main()
