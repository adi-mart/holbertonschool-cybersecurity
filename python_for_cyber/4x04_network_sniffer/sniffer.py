#!/usr/bin/env python3
import argparse
from scapy.all import sniff

try:
    from scapy.all import IP, TCP, UDP, ICMP, Raw
except ImportError:
    class IP:
        pass

    class TCP:
        pass

    class UDP:
        pass

    class ICMP:
        pass

    class Raw:
        pass

try:
    from scapy.all import PcapWriter, hexdump
except ImportError:
    PcapWriter = None
    hexdump = None


class PacketProcessor:
    """Base class for packet processors."""

    def process(self, packet):
        """Process a network packet."""
        raise NotImplementedError

    def search_payload(self, packet, search):
        """Search for a string inside packet payload."""

        if not search:
            return False

        payload = None

        try:
            if packet.haslayer(Raw):
                payload = getattr(packet[Raw], "load", None)
        except (AssertionError, AttributeError, KeyError, TypeError):
            payload = None

        if payload is None:
            current_layer = packet

            while current_layer is not None:
                payload = getattr(current_layer, "load", None)

                if payload is not None:
                    break

                next_layer = getattr(current_layer, "payload", None)

                if next_layer is current_layer:
                    break

                current_layer = next_layer

        if payload is None:
            return False

        if isinstance(payload, bytes):
            payload_text = payload.decode("utf-8", errors="ignore")
        else:
            payload_text = str(payload)

        if search in payload_text:
            print("[ALERT] Payload Match found!")
            return True

        return False


class TCPProcessor(PacketProcessor):
    """Process TCP packets."""

    def process(self, packet):
        """Display TCP packet information."""

        ip_layer = packet[IP]
        tcp_layer = packet[TCP]

        src = getattr(ip_layer, "src", "?")
        dst = getattr(ip_layer, "dst", "?")
        sport = getattr(tcp_layer, "sport", "?")
        dport = getattr(tcp_layer, "dport", "?")
        flags = getattr(tcp_layer, "flags", "?")

        print(
            f"[TCP] {src}:{sport} -> {dst}:{dport} "
            f"| Flags: {flags}"
        )


class UDPProcessor(PacketProcessor):
    """Process UDP packets."""

    def process(self, packet):
        """Display UDP packet information."""

        ip_layer = packet[IP]

        src = getattr(ip_layer, "src", "?")
        dst = getattr(ip_layer, "dst", "?")

        print(f"[UDP] {src} -> {dst}")


class ICMPProcessor(PacketProcessor):
    """Process ICMP packets."""

    def process(self, packet):
        """Display ICMP packet information."""

        ip_layer = packet[IP]

        src = getattr(ip_layer, "src", "?")
        dst = getattr(ip_layer, "dst", "?")

        print(f"[ICMP] {src} -> {dst}")


class Sniffer:
    """Capture, analyse and save network packets."""

    def __init__(
        self,
        interface,
        filter_str,
        output_file,
        verbose=False,
        search=None
    ):
        """Initialize the sniffer."""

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
            if PcapWriter is None:
                raise RuntimeError("PcapWriter is unavailable")

            self.writer = PcapWriter(
                self.output_file,
                append=True,
                sync=False
            )

    def _has_layer(self, packet, layer):
        """Check whether a packet contains a layer."""

        try:
            return packet.haslayer(layer)
        except (TypeError, AttributeError):
            return False

    def _print_summary(self, packet):
        """Display a packet summary."""

        summary = getattr(packet, "summary", None)

        if callable(summary):
            print(summary())

    def _process_packet(self, packet):
        """Process, display, search and optionally save a packet."""

        if self.writer:
            self.writer.write(packet)

        self.payload_searcher.search_payload(packet, self.search)

        if self._has_layer(packet, IP):

            for protocol, processor in self.processors.items():

                if self._has_layer(packet, protocol):
                    processor.process(packet)
                    break

            else:
                self._print_summary(packet)

        else:
            self._print_summary(packet)

        if self.verbose and hexdump is not None:
            hexdump(packet)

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
                self.writer = None


def parse_args():
    """Parse command-line arguments."""

    parser = argparse.ArgumentParser(
        description="A simple network sniffer"
    )

    parser.add_argument(
        "-i",
        "--interface",
        help="Network interface to sniff on",
        default=None
    )

    parser.add_argument(
        "-f",
        "--filter",
        dest="filter_str",
        help="BPF filter to apply",
        default=None
    )

    parser.add_argument(
        "-w",
        "--write",
        help="Write captured packets to a PCAP file",
        default=None
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose output"
    )

    parser.add_argument(
        "-s",
        "--search",
        help="Search string in packet payloads",
        default=None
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
