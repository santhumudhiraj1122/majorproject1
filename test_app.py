import pytest
from app import app
from scanner import normalize_sonarqube, normalize_trivy, normalize_zap


@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


def test_dashboard(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"AI-Powered DevSecOps" in response.data


def test_stats(client):
    response = client.get("/api/stats")
    assert response.status_code == 200
    assert response.json["total"] >= 3


def test_normalizers():
    assert normalize_sonarqube({"issues": [{"severity": "BLOCKER"}]})[0]["severity"] == "CRITICAL"
    assert normalize_trivy({"Results": [{"Vulnerabilities": [{"Severity": "HIGH"}]}]})[0]["severity"] == "HIGH"
    assert normalize_zap({"site": [{"alerts": [{"riskcode": "3"}]}]})[0]["severity"] == "HIGH"

