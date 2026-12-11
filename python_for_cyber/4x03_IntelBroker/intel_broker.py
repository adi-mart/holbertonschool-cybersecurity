#!/usr/bin/env python3
import subprocess
import sys
import xml.etree.ElementTree as ET

BASE_URL = "http://localhost:5000"


def _query(service: str, ip: str) -> dict:
    """Send a GET request to the mock API and return the JSON payload.

    Raises:
        requests.exceptions.ConnectionError: if the server is unreachable.
        requests.exceptions.Timeout: if the server does not answer in time.
        requests.HTTPError: if the status code is not 200.
    """
    import requests

    url = f"{BASE_URL}/{service}/{ip}"

    try:
        response = requests.get(url, timeout=5)
    except requests.exceptions.ConnectionError as error:
        raise requests.exceptions.ConnectionError(
            f"Could not connect to {service} API at {url}"
        ) from error
    except requests.exceptions.Timeout as error:
        raise requests.exceptions.Timeout(
            f"{service} API at {url} did not respond in time"
        ) from error

    if response.status_code != 200:
        raise requests.HTTPError(
            f"Unexpected status code {response.status_code} from {url}",
            response=response,
        )

    return response.json()


def query_virustotal(ip: str) -> dict:
    """Query the mock VirusTotal API for an IP address."""
    return _query("virustotal", ip)


def query_abuseipdb(ip: str) -> dict:
    """Query the mock AbuseIPDB API for an IP address."""
    return _query("abuseipdb", ip)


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

    def collect(self) -> None:
        """Run the three queries sequentially and store the results."""
        self.vt_data = query_virustotal(self.ip)
        self.abuse_data = query_abuseipdb(self.ip)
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
    import requests

    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <IP>", file=sys.stderr)
        return 1

    dossier = TargetDossier(sys.argv[1])

    try:
        dossier.collect()
    except (requests.exceptions.RequestException, RuntimeError,
            ET.ParseError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print(dossier.summary())
    return 0


if __name__ == "__main__":
    sys.exit(main())
