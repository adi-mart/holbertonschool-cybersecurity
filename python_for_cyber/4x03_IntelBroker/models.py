import asyncio
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from api_client import gather_intel
from scanner import parse_nmap_xml, run_nmap
from utils import is_error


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
        """Gather API intelligence and Nmap data concurrently."""
        intel, xml_data = await asyncio.gather(
            gather_intel(self.ip),
            run_nmap(self.ip),
        )
        self.vt_data, self.shodan_data, self.abuse_data = intel
        self.nmap_ports = parse_nmap_xml(xml_data)

    def to_dict(self) -> dict:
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
        with open(path, "w", encoding="utf-8") as file:
            json.dump(self.to_dict(), file, indent=2)
            file.write("\n")

    def summary(self) -> str:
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
