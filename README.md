# AI-Powered DevSecOps Vulnerability Scanner

Unified Flask dashboard for SonarQube, Trivy, and OWASP ZAP findings. It normalizes scanner reports and assigns a risk priority using a Python machine-learning model.

## Run locally

```powershell
py -m pip install -r requirements.txt
py app.py
```

Open http://localhost:5000.

## Run with Docker

```powershell
docker compose up --build
```

## API

- `GET /api/findings`
- `GET /api/stats`
- `POST /api/ingest` with `{"scanner":"trivy","report":{...}}`
