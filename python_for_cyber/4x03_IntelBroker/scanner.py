import asyncio
import xml.etree.ElementTree as ET

from utils import log


async def run_nmap(ip: str) -> str:
    """Scan ports 22 and 80 of an IP without blocking the event loop."""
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
    """Return open port numbers from an Nmap XML report."""
    root = ET.fromstring(xml_data)
    open_ports = []

    for port in root.findall("host/ports/port"):
        state = port.find("state")
        if state is not None and state.get("state") == "open":
            open_ports.append(int(port.get("portid")))

    return open_ports
