import json
import os
import sqlite3
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from uuid import uuid4
import xml.etree.ElementTree as ET

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from scanner import demo_hosts, scan_local

app = FastAPI(title="NetSentinel", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])
DB = Path(os.getenv("NETSENTINEL_DB", str(Path(__file__).with_name("scans.sqlite3"))))
scan_lock = threading.Lock()

class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["demo", "local"] = "demo"
    authorized: bool = False

def connection():
    conn = sqlite3.connect(DB)
    conn.execute("CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, created TEXT NOT NULL, report TEXT NOT NULL)")
    return conn

@app.get("/api/health")
def health():
    return {"status": "ok", "scope": "demo or loopback only"}

@app.post("/api/scans", status_code=201)
def create_scan(request: ScanRequest):
    if request.mode == "local" and not request.authorized:
        raise HTTPException(400, "Confirm permission to inspect this local machine.")
    if request.mode == "local" and os.getenv("NETSENTINEL_ALLOW_LOCAL") != "1":
        raise HTTPException(403, "Local scans are disabled. See the README.")
    if not scan_lock.acquire(blocking=False):
        raise HTTPException(429, "A scan is already running.")
    try:
        try:
            hosts = demo_hosts() if request.mode == "demo" else scan_local()
        except RuntimeError as exc:
            raise HTTPException(503, str(exc)) from exc
        except (subprocess.SubprocessError, ET.ParseError) as exc:
            raise HTTPException(502, "Local scan did not complete successfully.") from exc
        ports = [port for host in hosts for port in host["ports"]]
        report = {"id": str(uuid4()), "created": datetime.now(timezone.utc).isoformat(),
                  "mode": request.mode, "hosts": hosts,
                  "summary": {"hosts": len(hosts), "ports": len(ports),
                              "services": len({p["service"] for p in ports}),
                              "review": sum(bool(p["review"]) for p in ports)}}
        conn = connection()
        try:
            with conn:
                conn.execute("INSERT INTO scans VALUES (?, ?, ?)",
                             (report["id"], report["created"], json.dumps(report)))
        finally:
            conn.close()
        return report
    finally:
        scan_lock.release()

@app.get("/api/scans")
def history():
    conn = connection()
    try:
        return [json.loads(row[0]) for row in conn.execute("SELECT report FROM scans ORDER BY created DESC LIMIT 25")]
    finally:
        conn.close()

@app.get("/api/scans/{scan_id}/report")
def download_report(scan_id: str):
    conn = connection()
    try:
        row = conn.execute("SELECT report FROM scans WHERE id = ?", (scan_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        raise HTTPException(404, "Scan not found")
    return JSONResponse(json.loads(row[0]), headers={"Content-Disposition": "attachment; filename=netsentinel-report.json"})
