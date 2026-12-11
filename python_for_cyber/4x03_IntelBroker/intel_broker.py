#!/usr/bin/env python3
import argparse
import asyncio
import json
import os
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

BASE_URL = "http://localhost:5000"
CACHE_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "cache.json"
)
CACHE_TTL = 3600  # seconds (1 hour)
MAX_CONCURRENCY = 5
UNAVAILABLE = {"error": "Unavailable"}
VERBOSE = False


def log(message: str) -> None:
    """Print a status message, only in verbose mode."""
    if VERBOSE:
        print(message, flush=True)


def load_cache() -> dict:
    """Return the content of the cache file, or {} if missing or invalid."""
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as file:
            cache = json.load(file)
    except (OSError, json.JSONDecodeError):
        return {}
    return cache if isinstance(cache, dict) else {}


def get_cached(service: str, ip: str):
    """Return the cached data for (service, ip) if younger than 1 hour.

    Returns:
        The cached dict, or None if absent or expired.
    """
    entry = load_cache().get(f"{service}:{ip}")
    try:
        if time.time() - entry["timestamp"] < CACHE_TTL:
            return entry["data"]
    except (KeyError, TypeError):
        pass
    return None


def save_to_cache(service: str, ip: str, data: dict) -> None:
    """Store the data for (service, ip) in the cache with a timestamp."""
    cache = load_cache()
    cache[f"{service}:{ip}"] = {"timestamp": time.time(), "data": data}
    try:
        with open(CACHE_FILE, "w", encoding="utf-8") as file:
            json.dump(cache, file, indent=2)
    except OSError as error:
        print(f"Warning: cannot write cache: {error}", file=sys.stderr)


def is_error(data: dict) -> bool:
    """Return True if the data is an error result from a failed API."""
    return not isinstance(data, dict) or "error" in data


async def fetch_api(session, url: str) -> dict:
    """Send an async GET request and return the JSON payload.

    Never raises on API problems (server down, timeout, HTTP error,
    invalid JSON): it returns {"error": "Unavailable"} instead, so one
    failing source does not stop the whole script.

    Args:
        session: an open aiohttp.ClientSession.
        url: the full URL to query.
    """
    import aiohttp

    try:
        async with session.get(url) as response:
            if response.status != 200:
                print(f"Warning: HTTP {response.status} from {url}",
                      file=sys.stderr)
                return dict(UNAVAILABLE)
            return await response.json()
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as error:
        print(f"Warning: {url} failed: {error!r}", file=sys.stderr)
        return dict(UNAVAILABLE)


async def cached_fetch(session, service: str, ip: str) -> dict:
    """Return cached data if fresh, otherwise query the API and cache it.

    Failed queries are never cached, so the next run tries again.
    """
    cached = get_cached(service, ip)
    if cached is not None:
        log(f"[+] {service}: using cached data")
        return cached

    data = await fetch_api(session, f"{BASE_URL}/{service}/{ip}")
    if not is_error(data):
        save_to_cache(service, ip, data)
    return data


async def query_virustotal(session, ip: str) -> dict:
    """Query the mock VirusTotal API for an IP address (cached)."""
    log("[+] Querying VirusTotal...")
    return await cached_fetch(session, "virustotal", ip)


async def query_shodan(session, ip: str) -> dict:
    """Query the mock Shodan API for an IP address (cached)."""
    log("[+] Querying Shodan...")
    return await cached_fetch(session, "shodan", ip)


async def query_abuseipdb(session, ip: str) -> dict:
    """Query the mock AbuseIPDB API for an IP address (cached)."""
    log("[+] Querying AbuseIPDB...")
    return await cached_fetch(session, "abuseipdb", ip)


async def _limited(semaphore, coroutine):
    """Run a coroutine once the semaphore lets it start."""
    async with semaphore:
        return await coroutine


async def gather_intel(ip: str, semaphore=None) -> list:
    """Query VirusTotal, Shodan and AbuseIPDB at the same time.

    At most MAX_CONCURRENCY (5) requests run in parallel. Pass the same
    semaphore to several calls to share that limit between them.

    Returns:
        A list of 3 dicts, in this order: [VirusTotal, Shodan, AbuseIPDB].
        A failed source is {"error": "Unavailable"}.
    """
    import aiohttp

    if semaphore is None:
        semaphore = asyncio.Semaphore(MAX_CONCURRENCY)

    timeout = aiohttp.ClientTimeout(total=5)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        return await asyncio.gather(
            _limited(semaphore, query_virustotal(session, ip)),
            _limited(semaphore, query_shodan(session, ip)),
            _limited(semaphore, query_abuseipdb(session, ip)),
        )


async def run_nmap(ip: str) -> str:
    """Scan ports 22 and 80 of an IP with nmap, without blocking.

    Returns:
        The raw XML report written by nmap on stdout.

    Raises:
        RuntimeError: if nmap is not installed or exits with an error.
    """
    command = ["nmap", "-p", "22,80", ip, "-oX", "-"]
    log("[+] Running Nmap...")

    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as error:
        raise RuntimeError("nmap is not installed or not in PATH") from error

    stdout, stderr = await process.communicate()

    if process.returncode != 0:
        raise RuntimeError(
            f"nmap failed with code {process.returncode}: "
            f"{stderr.decode().strip()}"
        )

    log("[+] Nmap finished.")
    return stdout.decode()


def parse_nmap_xml(xml_data: str) -> list:
    """Return the list of open ports found in an nmap XML report.

    Raises:
        xml.etree.ElementTree.ParseError: if the XML is invalid.
    """
    root = ET.fromstring(xml_data)
    open_ports = []

    for port in root.findall("host/ports/port"):
        state = port.find("state")
        if state is not None and state.get("state") == "open":
            open_ports.append(int(port.get("portid")))

    return open_ports


class TargetDossier:
    """Gather and store intelligence about a single IP address."""

    def __init__(self, ip: str = None, vt_data: dict = None,
                 abuse_data: dict = None, nmap_ports: list = None,
                 shodan_data: dict = None):
        self.ip = ip
        self.vt_data = vt_data if vt_data is not None else {}
        self.abuse_data = abuse_data if abuse_data is not None else {}
        self.nmap_ports = nmap_ports if nmap_ports is not None else []
        self.shodan_data = shodan_data if shodan_data is not None else {}

    async def collect(self) -> None:
        """Run the three APIs (rate limited) and nmap at the same time."""
        intel, xml_data = await asyncio.gather(
            gather_intel(self.ip),
            run_nmap(self.ip),
        )
        self.vt_data, self.shodan_data, self.abuse_data = intel
        self.nmap_ports = parse_nmap_xml(xml_data)

    def to_dict(self) -> dict:
        """Return the dossier as a JSON-serializable dictionary."""
        return {
            "target": self.ip,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "intelligence": {
                "virustotal": self.vt_data,
                "shodan": self.shodan_data,
                "abuseipdb": self.abuse_data,
                "nmap_open_ports": self.nmap_ports,
            },
        }

    def save_json(self, path: str) -> None:
        """Write the dossier to a JSON file.

        Raises:
            OSError: if the file cannot be written.
        """
        with open(path, "w", encoding="utf-8") as file:
            json.dump(self.to_dict(), file, indent=2)
            file.write("\n")

    def summary(self) -> str:
        """Return a human-readable summary of the dossier."""
        if is_error(self.vt_data):
            vt_line = "Unavailable"
        else:
            vt_line = (f"score {self.vt_data.get('reputation_score')}, "
                       f"malicious: {self.vt_data.get('malicious')}")

        if is_error(self.shodan_data):
            shodan_line = "Unavailable"
        else:
            shodan_line = (f"ports {self.shodan_data.get('ports')}, "
                           f"os: {self.shodan_data.get('os')}")

        if is_error(self.abuse_data):
            abuse_line = "Unavailable"
        else:
            abuse_line = (
                f"score {self.abuse_data.get('abuse_confidence_score')}, "
                f"{self.abuse_data.get('reports')} reports"
            )

        return "\n".join([
            f"=== Dossier for {self.ip} ===",
            f"VirusTotal : {vt_line}",
            f"Shodan     : {shodan_line}",
            f"AbuseIPDB  : {abuse_line}",
            f"Open ports : {self.nmap_ports}",
        ])


def parse_args() -> argparse.Namespace:
    """Parse the command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Build a threat-intelligence dossier for an IP address."
    )
    parser.add_argument("ip", help="IP address to investigate")
    parser.add_argument(
        "-o", "--output",
        help="path of the JSON report to write (e.g. report.json)"
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="print status messages while the tool is running"
    )
    return parser.parse_args()


def main() -> int:
    """Build and print the dossier, and save it if --output is given."""
    global VERBOSE

    args = parse_args()
    VERBOSE = args.verbose
    dossier = TargetDossier(args.ip)

    try:
        asyncio.run(dossier.collect())
    except (RuntimeError, ET.ParseError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print(dossier.summary())

    if args.output:
        try:
            dossier.save_json(args.output)
        except OSError as error:
            print(f"Error: cannot write {args.output}: {error}",
                  file=sys.stderr)
            return 1
        print("[SUCCESS] Report generated.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
