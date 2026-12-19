"""Regression tests for scanner scope and report integrity; no live scans."""
from ipaddress import ip_address, ip_network
from unittest.mock import Mock

import pytest

import scanner


SAMPLE_XML = """<nmaprun>
  <host>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="5432"><state state="open"/>
        <service name="postgresql"/></port>
      <port protocol="tcp" portid="80"><state state="closed"/></port>
      <port protocol="tcp" portid="8080"><state state="open"/></port>
      <port protocol="tcp" portid="443"><state state="filtered"/></port>
    </ports>
  </host>
  <host>
    <address addr="192.0.2.55" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="22"><state state="open"/></port></ports>
  </host>
</nmaprun>"""


def test_parser_keeps_only_loopback_and_open_ports():
    hosts = scanner.parse_xml(SAMPLE_XML)
    assert [host["address"] for host in hosts] == ["127.0.0.1"]
    assert hosts[0]["ports"] == [
        {"port": 5432, "service": "postgresql", "review": "Review database exposure"},
        {"port": 8080, "service": "unknown", "review": None},
    ]


def test_scan_command_has_fixed_scope_and_timeout(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda _: "/mock/nmap")
    run = Mock(return_value=Mock(stdout=SAMPLE_XML))
    monkeypatch.setattr(scanner.subprocess, "run", run)

    assert scanner.scan_local() == scanner.parse_xml(SAMPLE_XML)
    run.assert_called_once_with(
        ["/mock/nmap", "-sT", "-n", "-Pn", "-p",
         "22,80,443,3000,3306,5000,5432,6379,8000,8080",
         "--max-retries", "1", "--host-timeout", "20s", "-oX", "-", "127.0.0.1"],
        capture_output=True, text=True, timeout=30, check=True,
    )


def test_missing_nmap_never_starts_subprocess(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda _: None)
    run = Mock()
    monkeypatch.setattr(scanner.subprocess, "run", run)

    with pytest.raises(RuntimeError, match="Nmap is not installed"):
        scanner.scan_local()
    run.assert_not_called()


def test_demo_uses_documentation_addresses_and_no_subprocess(monkeypatch):
    run = Mock()
    monkeypatch.setattr(scanner.subprocess, "run", run)
    hosts = scanner.demo_hosts()
    assert hosts
    assert all(ip_address(host["address"]) in ip_network("192.0.2.0/24") for host in hosts)
    run.assert_not_called()
