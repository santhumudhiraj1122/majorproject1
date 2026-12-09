from flask import Flask, jsonify, render_template, request
from pathlib import Path
import json

from scanner import normalize_sonarqube, normalize_trivy, normalize_zap
from risk_model import RiskModel

app = Flask(__name__)
findings_store = []
risk_model = RiskModel()


def load_demo_findings():
    demo_file = Path(__file__).with_name("sample_findings.json")
    if demo_file.exists():
        return json.loads(demo_file.read_text(encoding="utf-8"))
    return []


findings_store = load_demo_findings()
for finding in findings_store:
    finding["risk_score"] = risk_model.predict([finding])[0]


@app.route("/")
def dashboard():
    return render_template("index.html", findings=findings_store)


@app.route("/api/findings")
def findings():
    return jsonify(findings_store)


@app.route("/api/stats")
def stats():
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for finding in findings_store:
        severity = finding.get("severity", "LOW").upper()
        if severity in counts:
            counts[severity] += 1
    return jsonify({"total": len(findings_store), "severity": counts})


@app.route("/api/ingest", methods=["POST"])
def ingest():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "JSON object required"}), 400

    scanner = payload.get("scanner", "").lower()
    data = payload.get("report")
    if scanner == "sonarqube":
        normalized = normalize_sonarqube(data)
    elif scanner == "trivy":
        normalized = normalize_trivy(data)
    elif scanner == "zap":
        normalized = normalize_zap(data)
    else:
        return jsonify({"error": "scanner must be sonarqube, trivy, or zap"}), 400

    scores = risk_model.predict(normalized)
    for finding, score in zip(normalized, scores):
        finding["risk_score"] = score
    findings_store.extend(normalized)
    findings_store.sort(key=lambda item: item["risk_score"], reverse=True)
    return jsonify({"accepted": len(normalized), "findings": normalized}), 201


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)

