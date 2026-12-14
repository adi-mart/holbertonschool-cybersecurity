#!/usr/bin/env python3
import contextlib
import io
import unittest
from scapy.all import IP, TCP
from sniffer import TCPProcessor


class TestTCPProcessor(unittest.TestCase):
    def test_process_prints_ip_and_ports(self):
        packet = IP(src="1.1.1.1", dst="2.2.2.2") / TCP(
            sport=12345,
            dport=80,
        )
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            TCPProcessor().process(packet)

        self.assertIn(
            "[TCP] 1.1.1.1:12345 -> 2.2.2.2:80",
            output.getvalue(),
        )


if __name__ == "__main__":
    unittest.main()
