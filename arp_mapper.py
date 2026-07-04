from scapy.all import ARP, Ether, srp
import threading
import socket
import requests
import csv

print("=" * 60)
print("        Python ARP Network Mapper")
print("=" * 60)

network = input("Enter Network Range (Example: 192.168.1.0/24): ")

results = []
lock = threading.Lock()


def get_vendor(mac):
    try:
        url = f"https://api.macvendors.com/{mac}"
        response = requests.get(url, timeout=3)

        if response.status_code == 200:
            return response.text
        else:
            return "Unknown"

    except:
        return "Unknown"


def scan(ip_range):

    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")

    packet = ether / arp

    result = srp(packet, timeout=2, verbose=0)[0]

    for sent, received in result:

        ip = received.psrc
        mac = received.hwsrc

        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except:
            hostname = "Unknown"

        vendor = get_vendor(mac)

        data = {
            "IP": ip,
            "MAC": mac,
            "Hostname": hostname,
            "Vendor": vendor
        }

        with lock:
            results.append(data)

            print(f"""
IP Address : {ip}
MAC Address: {mac}
Hostname   : {hostname}
Vendor     : {vendor}
{'-' * 60}
""")


thread = threading.Thread(target=scan, args=(network,))
thread.start()
thread.join()

if results:

    with open("results.txt", "w") as file:

        for device in results:
            file.write(
                f"IP: {device['IP']} | "
                f"MAC: {device['MAC']} | "
                f"Hostname: {device['Hostname']} | "
                f"Vendor: {device['Vendor']}\n"
            )

    with open("results.csv", "w", newline="") as csvfile:

        writer = csv.writer(csvfile)

        writer.writerow(["IP Address", "MAC Address", "Hostname", "Vendor"])

        for device in results:
            writer.writerow([
                device["IP"],
                device["MAC"],
                device["Hostname"],
                device["Vendor"]
            ])

    print("\n[+] Results saved to results.txt")
    print("[+] Results saved to results.csv")

else:
    print("\n[-] No devices found.")