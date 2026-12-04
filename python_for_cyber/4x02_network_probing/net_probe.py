#!/usr/bin/env python3
import argparse
import json
import math
import socket
import time
from concurrent.futures import ThreadPoolExecutor

MAX_WORKERS = 50
CONNECT_TIMEOUT = 1
BANNER_TIMEOUT = 2
KNOWN_VULNERABLE = (
    "vsftpd 2.3.4",
    "Apache 2.2.8",
)

COMMON_SERVICES = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    80: "http",
    110: "pop3",
    123: "ntp",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8080: "http-alt",
}


def parse_port_range(port_range: str) -> tuple:
    """Parse 'START-END' into a (start, end) tuple of ints."""
    try:
        start, end = (int(p) for p in port_range.split("-", maxsplit=1))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "ports must be in the form START-END"
        ) from exc

    if not 1 <= start <= end <= 65535:
        raise argparse.ArgumentTypeError(
            "ports must be between 1 and 65535, with START <= END"
        )
    return start, end


def guess_service(port: int) -> str:
    """Return the usual service name for a port, or 'unknown'."""
    return COMMON_SERVICES.get(port, "unknown")


def check_vulnerability(banner: str) -> bool:
    """Return True if the banner matches a known vulnerable version."""
    banner = banner.lower()
    return any(sig.lower() in banner for sig in KNOWN_VULNERABLE)


def check_port(ip: str, port: int) -> bool:
    """Return True if a TCP connection to ip:port succeeds."""
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT):
            return True
    except OSError:
        return False


def get_banner(ip: str, port: int) -> str:
    """Grab a banner from ip:port, or 'Unknown' if none is returned."""
    try:
        with socket.create_connection(
            (ip, port), timeout=BANNER_TIMEOUT
        ) as sock:
            sock.settimeout(BANNER_TIMEOUT)
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = sock.recv(1024).decode(errors="ignore").strip()
    except OSError:
        return "Unknown"
    return banner or "Unknown"


def ping_sweep(subnet: str) -> list:
    """Return hosts of a /24 subnet (e.g. '192.168.1') answering on port 80."""
    return [
        ip
        for ip in (f"{subnet}.{i}" for i in range(1, 255))
        if check_port(ip, 80)
    ]


def scan_one(ip: str, port: int):
    """Scan a single port. Return a result dict if open, else None."""
    if not check_port(ip, port):
        return None

    banner = get_banner(ip, port)
    vulnerable = check_vulnerability(banner)
    suffix = " [VULNERABLE]" if vulnerable else ""
    print(f"[+] Port {port} Open: {banner}{suffix}")

    return {
        "port": port,
        "state": "open",
        "service": guess_service(port) if banner == "Unknown" else banner,
        "vulnerability": "YES" if vulnerable else "NO",
    }


def scan_ports(
    ip: str, start_port: int, end_port: int, delay: float = 0.0
) -> list:
    """Scan a port range concurrently and return the open ports."""
    print(f"Scanning {ip} from {start_port} to {end_port}...")
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = []
        for port in range(start_port, end_port + 1):
            if delay > 0:
                print(f"[DEBUG] Sleeping {delay:g}s before next packet...")
                time.sleep(delay)
            futures.append(executor.submit(scan_one, ip, port))
        return [
            result
            for result in (future.result() for future in futures)
            if result
        ]


def non_negative_float(value: str) -> float:
    """argparse type: a finite float >= 0."""
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if not math.isfinite(number) or number < 0:
        raise argparse.ArgumentTypeError(
            "must be a finite, non-negative number"
        )
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan a target's TCP ports.")
    parser.add_argument("-t", "--target", required=True, help="Target IP")
    parser.add_argument(
        "-p",
        "--ports",
        required=True,
        type=parse_port_range,
        metavar="START-END",
        help="Port range to scan, e.g. 1-1000",
    )
    parser.add_argument(
        "-o", "--output", help="Write scan results to a JSON file"
    )
    parser.add_argument(
        "-d",
        "--delay",
        type=non_negative_float,
        default=0.0,
        help="Seconds to pause before each scan attempt (default: 0)",
    )
    return parser


def main():
    args = build_parser().parse_args()
    start_port, end_port = args.ports

    results = scan_ports(args.target, start_port, end_port, args.delay)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as output_file:
            json.dump(results, output_file, indent=2)
            output_file.write("\n")


if __name__ == "__main__":
    main()
