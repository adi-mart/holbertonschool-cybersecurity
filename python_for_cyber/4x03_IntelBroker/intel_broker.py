#!/usr/bin/env python3
import asyncio
import subprocess
import sys
import xml.etree.ElementTree as ET

BASE_URL = "http://localhost:5000"


async def fetch_api(session, url: str) -> dict:
    """Send an async GET request and return the JSON payload.

    Args:
        session: an open aiohttp.ClientSession.
        url: the full URL to query.

    Raises:
        aiohttp.ClientConnectionError: if the server is unreachable.
        aiohttp.ClientResponseError: if the status code is not 200.
        asyncio.TimeoutError: if the server does not answer in time.
    """
    import aiohttp

    try:
        async with session.get(url) as response:
            if response.status != 200:
                raise aiohttp.ClientResponseError(
                    response.request_info,
                    response.history,
                    status=response.status,
                    message=f"Unexpected status code {response.status}",
                )
            return await response.json()
    except aiohttp.ClientConnectionError as error:
        raise aiohttp.ClientConnectionError(
            f"Could not connect to API at {url}"
        ) from error


async def query_virustotal(session, ip: str) -> dict:
    """Query the mock VirusTotal API for an IP address."""
    return await fetch_api(session, f"{BASE_URL}/virustotal/{ip}")


async def query_shodan(session, ip: str) -> dict:
    """Query the mock Shodan API for an IP address."""
    return await fetch_api(session, f"{BASE_URL}/shodan/{ip}")


async def query_abuseipdb(session, ip: str) -> dict:
    """Query the mock AbuseIPDB API for an IP address."""
    return await fetch_api(session, f"{BASE_URL}/abuseipdb/{ip}")


async def gather_intel(ip: str) -> list:
    """Query VirusTotal, Shodan and AbuseIPDB at the same time.

    Returns:
        A list of 3 dicts, in this order: [VirusTotal, Shodan, AbuseIPDB].
    """
    import aiohttp

    timeout = aiohttp.ClientTimeout(total=5)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        return await asyncio.gather(
            query_virustotal(session, ip),
            query_shodan(session, ip),
            query_abuseipdb(session, ip),
        )


def run_nmap(ip: str) -> str:
    """Scan ports 22 and 80 of an IP with nmap and return the raw XML.

    Raises:
        RuntimeError: if nmap is not installed or exits with an error.
    """
    command = ["nmap", "-p", "22,80", ip, "-oX", "-"]

    try:
        result = subprocess.run(command, capture_output=True, text=True)
    except FileNotFoundError as error:
        raise RuntimeError("nmap is not installed or not in PATH") from error

    if result.returncode != 0:
        raise RuntimeError(
            f"nmap failed with code {result.returncode}: "
            f"{result.stderr.strip()}"
        )

    return result.stdout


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
                 abuse_data: dict = None, nmap_ports: list = None):
        self.ip = ip
        self.vt_data = vt_data if vt_data is not None else {}
        self.abuse_data = abuse_data if abuse_data is not None else {}
        self.nmap_ports = nmap_ports if nmap_ports is not None else []

    async def collect(self) -> None:
        """Run the three queries one after the other and store results."""
        import aiohttp

        timeout = aiohttp.ClientTimeout(total=5)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            self.vt_data = await query_virustotal(session, self.ip)
            self.abuse_data = await query_abuseipdb(session, self.ip)
        self.nmap_ports = parse_nmap_xml(run_nmap(self.ip))

    def summary(self) -> str:
        """Return a human-readable summary of the dossier."""
        return "\n".join([
            f"=== Dossier for {self.ip} ===",
            f"VirusTotal : score {self.vt_data.get('reputation_score')}, "
            f"malicious: {self.vt_data.get('malicious')}",
            f"AbuseIPDB  : score "
            f"{self.abuse_data.get('abuse_confidence_score')}, "
            f"{self.abuse_data.get('reports')} reports",
            f"Open ports : {self.nmap_ports}",
        ])


def main() -> int:
    """Build and print the dossier for the IP given on the command line."""
    import aiohttp

    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <IP>", file=sys.stderr)
        return 1

    dossier = TargetDossier(sys.argv[1])

    try:
        asyncio.run(dossier.collect())
    except (aiohttp.ClientError, asyncio.TimeoutError, RuntimeError,
            ET.ParseError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print(dossier.summary())
    return 0


if __name__ == "__main__":
    sys.exit(main())
