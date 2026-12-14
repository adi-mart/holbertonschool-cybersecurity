# Network Sniffer

# PySniffer
 
![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![Scapy](https://img.shields.io/badge/scapy-required-green)
 
## Description
 
PySniffer is a command-line network sniffer written in Python on top of
[Scapy](https://scapy.net/). It captures packets on a network interface,
identifies their protocol and prints a one-line summary for each of them.
 
Features:
 
- Live capture on any network interface
- BPF filtering (for example `tcp port 80`)
- Protocol dispatch for TCP, UDP and ICMP over IPv4
- Payload search: raises an alert when a given string is found in the raw data
- PCAP export, readable later with Wireshark
- Optional hexadecimal dump of each packet
- Packet statistics per protocol when the capture stops
- Capture and processing decoupled with a thread and a queue
 
Only use this tool on networks you own or are explicitly authorized to
monitor. Capturing traffic without permission may be illegal.
 
## Installation
 
Requirements:
 
- Python 3.8 or later
- Root privileges (needed to capture packets)
 
Clone the repository and move to the project directory:
 
```shell
git clone https://github.com/<your-username>/holbertonschool-cybersecurity.git
cd holbertonschool-cybersecurity/python_for_cyber/4x04_network_sniffer
```
 
Create a virtual environment and install Scapy:
 
```shell
python3 -m venv venv
source venv/bin/activate
pip install scapy
```
 
Make the script executable:
 
```shell
chmod +x sniffer.py
```
 
## Usage
 
Packet capture requires root privileges. If you use a virtual environment,
call its Python interpreter explicitly, because `sudo` does not keep your
activated environment:
 
```shell
sudo ./venv/bin/python3 sniffer.py [options]
```
 
If Scapy is installed system-wide, this is enough:
 
```shell
sudo ./sniffer.py [options]
```
 
### Options
 
| Option | Description |
| --- | --- |
| `-i`, `--interface` | Network interface to sniff on (default: Scapy default) |
| `-f`, `--filter` | BPF filter to apply, for example `"tcp port 80"` |
| `-w`, `--write` | Write captured packets to a PCAP file |
| `-s`, `--search` | String to look for in packet payloads |
| `-v`, `--verbose` | Print a hexadecimal dump of each packet |
 
### Examples
 
Capture everything on the default interface:
 
```shell
sudo ./sniffer.py
```
 
Capture only HTTP traffic on `eth0`:
 
```shell
sudo ./sniffer.py -i eth0 -f "tcp port 80"
```
 
Save the capture to a file for Wireshark:
 
```shell
sudo ./sniffer.py -w capture.pcap
```
 
Look for a string in cleartext payloads:
 
```shell
sudo ./sniffer.py -f "tcp port 80" -s "password"
```
 
Stop the capture at any time with `Ctrl+C`.
 
### Sample output
 
```
[INFO] PySniffer initialized.
[TCP] 192.168.1.5:54321 -> 142.250.1.1:80 | Flags: S
[UDP] 192.168.1.5 -> 8.8.8.8
[ICMP] 192.168.1.5 -> 1.1.1.1
[ALERT] Payload Match found!
^C[INFO] Stopping capture...
[INFO] Packet statistics:
TCP: 1
UDP: 1
ICMP: 1
```
 
## Architecture
 
Printing to the console is slow because it blocks on I/O. If the capture
loop had to print every packet itself, it could miss packets when traffic is
high. PySniffer separates capturing from processing with a producer/consumer
design:
 
```
 +-------------------+      +---------+      +-----------------------+
 | Thread 1: capture | ---> |  Queue  | ---> | Thread 2: processing  |
 | sniff() callback  |      | (FIFO)  |      | write, search, print  |
 +-------------------+      +---------+      +-----------------------+
```
 
- **Thread 1 (capture)**: Scapy's `sniff()` calls `_enqueue_packet`, which
  only puts the packet in the queue. This is fast, so the capture is never
  slowed down by the console.
- **Queue**: a thread-safe FIFO buffer (`queue.Queue`) between the two threads.
- **Thread 2 (processing)**: `_process_queue` takes packets from the queue and
  calls `_process_packet`, which writes the packet to the PCAP file, searches
  the payload, dispatches it to the right processor and updates the statistics.
 
Shutdown is clean: on `Ctrl+C`, a `None` value is pushed in the queue as a
stop signal. The processing thread first handles every packet still waiting,
then exits. The main thread waits for it with `join()` before closing the PCAP
file and printing the statistics, so nothing is lost or counted twice.
 
### Packet processors
 
Protocol handling uses the strategy pattern:
 
- `PacketProcessor`: base class defining `process(packet)`
- `TCPProcessor`: prints source, destination, ports and TCP flags
- `UDPProcessor`: prints source and destination
- `ICMPProcessor`: prints source and destination
 
The `Sniffer` class picks the right processor according to the layers present
in each packet. Packets without an IP layer, or without TCP, UDP or ICMP, are
not displayed.

## Tests

Run the unit tests from this directory:

```bash
python tests.py
```
