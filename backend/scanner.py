"""Bounded, local-only TCP service inventory and synthetic demo data."""
import subprocess
import shutil
import xml.etree.ElementTree as ET

PORTS = "22,80,443,3000,3306,5000,5432,6379,8000,8080"
REVIEW = {21: "Review unencrypted FTP", 23: "Review unencrypted Telnet",
          3306: "Review database exposure", 5432: "Review database exposure",
          6379: "Review cache exposure"}

def demo_hosts():
    return [
        {"address": "192.0.2.10", "name": "Demo web server", "ports": [
            {"port": 80, "service": "http", "review": None},
            {"port": 443, "service": "https", "review": None}]},
        {"address": "192.0.2.20", "name": "Demo database", "ports": [
            {"port": 5432, "service": "postgresql", "review": REVIEW[5432]}]},
        {"address": "192.0.2.30", "name": "Demo workstation", "ports": [
            {"port": 22, "service": "ssh", "review": None}]}
    ]

def parse_xml(output):
    root = ET.fromstring(output)
    hosts = []
    for host in root.findall("host"):
        address = host.find("address[@addrtype='ipv4']")
        if address is None or address.get("addr") != "127.0.0.1":
            continue
        ports = []
        for item in host.findall("ports/port"):
            state = item.find("state")
            if state is None or state.get("state") != "open":
                continue
            number = int(item.get("portid"))
            svc = item.find("service")
            ports.append({"port": number, "service": svc.get("name", "unknown") if svc is not None else "unknown",
                          "review": REVIEW.get(number)})
        hosts.append({"address": "127.0.0.1", "name": "Local machine", "ports": ports})
    return hosts

def scan_local():
    binary = shutil.which("nmap")
    if not binary:
        raise RuntimeError("Nmap is not installed or not on PATH.")
    # Fixed loopback destination and fixed ports: no user-supplied shell arguments.
    result = subprocess.run([binary, "-sT", "-n", "-Pn", "-p", PORTS,
                             "--max-retries", "1", "--host-timeout", "20s",
                             "-oX", "-", "127.0.0.1"],
                            capture_output=True, text=True, timeout=30, check=True)
    return parse_xml(result.stdout)
