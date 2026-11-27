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
