# Python ARP Network Mapper

## Introduction

Python ARP Network Mapper is a cybersecurity reconnaissance tool that discovers active devices on a local network using ARP scanning.

## Features

- ARP scanning
- IP to MAC mapping
- hostname detection
- MAC vendor lookup
- CSV/TXT export
- threaded scanning

## Technologies Used

- Python
- Scapy
- Socket
- Requests
- CSV

## Installation

pip install scapy requests

## Usage

python arp_mapper.py

Enter network range:

192.168.56.0/24

## Example Output

IP Address : 192.168.56.101
MAC Address: 08:00:27:65:43:21
Hostname   : DESKTOP-PC
Vendor     : Intel Corporate

## Files

- arp_mapper.py → main scanner
- results.txt → text results
- results.csv → spreadsheet results
- README.md → documentation

## Skills Learned

- ARP protocol
- packet crafting
- network reconnaissance
- multithreading
- file handling

## Future Improvements

- GUI version
- live monitoring
- OS detection
- subnet auto-discovery
- SQLite logging
- color terminal output

## Disclaimer

This tool is for educational and authorized testing purposes only.
