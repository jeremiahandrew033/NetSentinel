# NetSentinel

**Local network security inventory & review dashboard**

[![CI](https://github.com/jeremiahandrew033/NetSentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/jeremiahandrew033/NetSentinel/actions/workflows/ci.yml)

A cybersecurity and full-stack development portfolio project. NetSentinel inventories selected TCP ports on the local machine and presents results in a React dashboard. A simulated demo works without Nmap or network scanning.

## Features (v0.1)

- Demo mode with explicitly synthetic data.
- Optional Nmap TCP-connect scan of a fixed loopback address and ten predefined ports.
- Host and service inventory, summary cards and heuristic security review indicators.
- SQLite scan history and JSON report export.
- FastAPI REST API and a responsive React/TypeScript dashboard.
- Automated API tests and frontend type-check/build workflow.

## Architecture

```mermaid
flowchart LR
  UI[React dashboard] --> API[FastAPI]
  API --> Demo[Synthetic demo]
  API --> Local[Opt-in local Nmap]
  API --> DB[(SQLite history)]
  API --> Export[JSON report]
```

## Quick start

Requirements: Python 3.10+, Node.js 22+, npm; Nmap is optional.

In a terminal:

```bash
git clone https://github.com/jeremiahandrew033/NetSentinel.git
cd NetSentinel/backend
python -m venv .venv
```

Activate the virtual environment: Windows PowerShell: `.venv\Scripts\Activate.ps1`; macOS/Linux: `source .venv/bin/activate`.

```bash
python -m pip install -r requirements.txt
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

In a second terminal from the repository root:

```bash
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173 and select **Simulated demo → Run scan**. API docs: http://127.0.0.1:8000/docs.

## Optional local scan

Install Nmap from its official distribution and confirm `nmap --version` works. Stop the backend, enable the local scan opt-in and restart.

PowerShell:

```powershell
$env:NETSENTINEL_ALLOW_LOCAL="1"
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

macOS/Linux:

```bash
NETSENTINEL_ALLOW_LOCAL=1 python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Choose local mode and confirm authorization. The scan only checks the backend machine's loopback address (127.0.0.1). Nmap service labels are port-based hints, not verified software versions.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/health | Health check |
| POST | /api/scans | Create demo or opt-in local report |
| GET | /api/scans | Latest 25 reports |
| GET | /api/scans/{id}/report | Download JSON |

## Test

From the backend folder with the environment active, run `python -m pytest -q`. From the frontend folder, run `npm run build`. CI runs both on pushes and pull requests.

## Security and limitations

This educational application is intended for single-user local use; it has no user authentication. Do not expose its API or dev server to the internet. Live scans are disabled by default, target and port scope are fixed, process execution uses an argument list without a shell, scans have a timeout and concurrent scans are rejected. Demo addresses are documentation-only addresses. Review indicators are not CVE findings or evidence of exploitable vulnerabilities. The repository does not implement exploitation, credential testing, arbitrary-network scanning or automated remediation.

Future work: add report filtering, verified service metadata in a controlled test lab, dependency locking, additional validation and screenshot documentation.

## License

MIT — see [LICENSE](LICENSE).
