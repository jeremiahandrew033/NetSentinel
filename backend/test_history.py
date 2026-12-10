"""Regression coverage for scan history and report retention."""
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

import main


def test_history_limit_order_and_older_report_retention(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB", tmp_path / "history.sqlite3")
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    timestamps = iter(start + timedelta(seconds=i) for i in range(27))

    class FixedClock:
        @staticmethod
        def now(tz):
            return next(timestamps).astimezone(tz)

    monkeypatch.setattr(main, "datetime", FixedClock)
    with TestClient(main.app) as client:
        empty = client.get("/api/scans")
        assert empty.status_code == 200
        assert empty.json() == []

        reports = []
        for _ in range(27):
            response = client.post("/api/scans", json={"mode": "demo"})
            assert response.status_code == 201
            reports.append(response.json())

        history = client.get("/api/scans")
        assert history.status_code == 200
        assert history.json() == list(reversed(reports[-25:]))
        assert len({report["id"] for report in reports}) == 27

        for older_report in reports[:2]:
            exported = client.get(f"/api/scans/{older_report['id']}/report")
            assert exported.status_code == 200
            assert exported.json() == older_report
            assert exported.headers["content-disposition"] == (
                "attachment; filename=netsentinel-report.json"
            )
