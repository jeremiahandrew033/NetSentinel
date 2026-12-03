import pytest
from fastapi.testclient import TestClient
import main
from scanner import parse_xml

@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB", tmp_path / "scans.db")
    monkeypatch.delenv("NETSENTINEL_ALLOW_LOCAL", raising=False)
    return TestClient(main.app)

def test_demo_history_and_export(client):
    result = client.post("/api/scans", json={"mode": "demo"})
    assert result.status_code == 201
    report = result.json()
    assert report["summary"] == {"hosts": 3, "ports": 4, "services": 4, "review": 1}
    assert client.get("/api/scans").json()[0] == report
    response = client.get("/api/scans/" + report["id"] + "/report")
    assert response.json() == report
    assert "attachment" in response.headers["content-disposition"]

def test_local_disabled(client):
    assert client.post("/api/scans", json={"mode": "local"}).status_code == 400
    assert client.post("/api/scans", json={"mode": "local", "authorized": True}).status_code == 403

def test_arbitrary_target_rejected(client):
    assert client.post("/api/scans", json={"mode": "local", "target": "192.0.2.1"}).status_code == 422

def test_missing_report(client):
    assert client.get("/api/scans/missing/report").status_code == 404

def test_parse():
    xml = '<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><ports><port portid="80"><state state="open"/><service name="http"/></port><port portid="22"><state state="closed"/></port></ports></host></nmaprun>'
    assert parse_xml(xml)[0]["ports"] == [{"port": 80, "service": "http", "review": None}]

def test_local_mock(client, monkeypatch):
    monkeypatch.setenv("NETSENTINEL_ALLOW_LOCAL", "1")
    monkeypatch.setattr(main, "scan_local", lambda: [])
    result = client.post("/api/scans", json={"mode": "local", "authorized": True})
    assert result.status_code == 201
    assert result.json()["summary"]["hosts"] == 0


@pytest.mark.parametrize("error, expected_status", [
    (RuntimeError("Scanner unavailable"), 503),
    (main.subprocess.TimeoutExpired(cmd="nmap", timeout=1), 502),
    (main.ET.ParseError("Invalid scanner output"), 502),
])
def test_failed_scan_releases_lock_without_persisting_report(client, monkeypatch, error, expected_status):
    """Failed local scans must not persist reports or block later scans."""
    monkeypatch.setenv("NETSENTINEL_ALLOW_LOCAL", "1")

    def fail_scan():
        raise error

    monkeypatch.setattr(main, "scan_local", fail_scan)
    failed = client.post("/api/scans", json={"mode": "local", "authorized": True})
    assert failed.status_code == expected_status
    assert client.get("/api/scans").json() == []

    recovered = client.post("/api/scans", json={"mode": "demo"})
    assert recovered.status_code == 201
    assert client.get("/api/scans").json() == [recovered.json()]


def test_busy_scan_rejected_without_persisting_report(client):
    """Reject overlapping scans while keeping existing lock ownership intact."""
    with main.scan_lock:
        response = client.post("/api/scans", json={"mode": "demo"})
        assert response.status_code == 429
        assert main.scan_lock.locked()
        assert client.get("/api/scans").json() == []

    assert client.post("/api/scans", json={"mode": "demo"}).status_code == 201
