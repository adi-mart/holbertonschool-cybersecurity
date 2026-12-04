#!/usr/bin/env python3
import argparse
import json
import math
import random
import socket
import time
from concurrent.futures import ThreadPoolExecutor

bad_vulnerabilities = [
    "vsftpd 2.3.4",
    "Apache 2.2.8",
]
SCAN_DELAY = 0.0
RANDOM_SCAN = False


def check_vulnerability(banner: str) -> str:
    normalized_banner = banner.lower()
    if any(
        signature.lower() in normalized_banner
        for signature in bad_vulnerabilities
    ):
        return "[VULNERABLE]"
    return ""


def parse_port_range(port_range: str) -> tuple:
    try:
        start_port, end_port = (
            int(port) for port in port_range.split("-", maxsplit=1)
        )
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "ports must be in the form START-END"
        ) from exc

    if not (1 <= start_port <= end_port <= 65535):
        raise argparse.ArgumentTypeError(
            "ports must be between 1 and 65535, with START <= END"
        )

    return start_port, end_port


def guess_service(port: int) -> str:
    common_services = {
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
    return common_services.get(port, "unknown")


def scan_one(ip, port, delay=None):
    """Scan one port (runs in a worker thread).

    The delay defaults to the global SCAN_DELAY set from --delay.
    """
    if delay is None:
        delay = SCAN_DELAY
    if delay > 0:
        print(f"[DEBUG] Sleeping {delay:g}s before next packet...")
        time.sleep(delay)

    if check_port(ip, port):
        banner = get_banner(ip, port)
        service = guess_service(port) if banner == "Unknown" else banner
        vulnerability_status = check_vulnerability(banner)
        status_suffix = (
            f" {vulnerability_status}" if vulnerability_status else ""
        )
        print(f"[+] Port {port} Open: {banner}{status_suffix}")
        return {
            "port": port,
            "state": "open",
            "service": service,
            "vulnerability": "YES" if vulnerability_status else "NO",
        }


def scan_ports(ip, start_port, end_port):
    print(f"Scanning {ip} from {start_port} to {end_port}...")
    ports = list(range(start_port, end_port + 1))
    if RANDOM_SCAN:
        print("Scanning ports randomly...")
        random.shuffle(ports)

    with ThreadPoolExecutor(max_workers=50) as ex:
        results = ex.map(lambda p: scan_one(ip, p, SCAN_DELAY), ports)
        return [r for r in results if r]


def get_banner(ip: str, port: int) -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2)

    try:
        sock.connect((ip, port))
        sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")

        banner = sock.recv(1024).decode(errors="ignore").strip()

        if not banner:
            return "Unknown"

        return banner

    except OSError:
        return "Unknown"

    finally:
        sock.close()


def ping_sweep(subnet: str) -> list:
    live_hosts = []

    for i in range(1, 255):
        ip = f"{subnet}.{i}"

        if check_port(ip, 80):
            live_hosts.append(ip)

    return live_hosts


def check_port(ip: str, port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1)

    try:
        sock.connect((ip, port))
        return True
    except (ConnectionRefusedError, socket.timeout, socket.gaierror, OSError):
        return False
    finally:
        sock.close()


def main():
    global SCAN_DELAY, RANDOM_SCAN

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
        type=float,
        default=0.0,
        help="Seconds to pause before each scan attempt (default: 0)",
    )
    parser.add_argument(
        "-r",
        "--random",
        action="store_true",
        help="Shuffle the ports before scanning them",
    )
    args = parser.parse_args()

    if not math.isfinite(args.delay) or args.delay < 0:
        parser.error("--delay must be a finite, non-negative number")

    start_port, end_port = args.ports
    SCAN_DELAY = args.delay
    RANDOM_SCAN = args.random
    results = scan_ports(args.target, start_port, end_port)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as output_file:
            json.dump(results, output_file, indent=2)
            output_file.write("\n")


if __name__ == "__main__":
    main()
