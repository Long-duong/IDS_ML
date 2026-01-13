from flask import Flask, jsonify, render_template
from datetime import datetime
import threading
import os
import json

# =========================
# IMPORT MODULE IDS
# =========================
from scripts.suricata_parser import start_watching
from scripts.ids_engine import IDSEngine
from scripts.alert_system import AlertSystem

# =========================
# FLASK APP
# =========================
app = Flask(__name__)

# =========================
# GLOBAL STATE
# =========================
alerts = []
ids_engine = IDSEngine(model_path="../models")

alert_system = AlertSystem(config={
    "email_from": "your_email@gmail.com",
    "email_to": "admin@gmail.com",
    "email_password": "password",
    "smtp_server": "smtp.gmail.com",
    "webhook_url": None
})

# =========================
# CORE LOGIC
# =========================
def handle_suricata_alert(suricata_alert):
    """
    Xử lý alert từ Suricata
    - CRITICAL  → báo ngay
    - WARNING / INFO → đưa qua ML kiểm tra
    """

    suricata_severity = suricata_alert.get("alert", {}).get("severity", 3)

    # =========================
    # 1️⃣ SURICATA BÁO CHẮC CHẮN
    # =========================
    if suricata_severity == 1:
        alert = {
            "timestamp": suricata_alert.get("timestamp"),
            "source_ip": suricata_alert.get("src_ip"),
            "dest_ip": suricata_alert.get("dest_ip"),
            "protocol": suricata_alert.get("proto"),
            "ml_prediction": suricata_alert.get("alert", {}).get("signature"),
            "ml_confidence": 0.95,
            "severity": "critical",
            "tool_detected": "Suricata",
        }

        alerts.append(alert)
        alert_system.send_alert(alert)
        return

    # =========================
    # 2️⃣ NGHI NGỜ → QUA ML
    # =========================
    ml_alert = ids_engine.process_alert(suricata_alert)

    if ml_alert:
        alerts.append(ml_alert)
        alert_system.send_alert(ml_alert)

    # Nếu ML trả về None → BENIGN → bỏ qua


# =========================
# START SURICATA WATCHER
# =========================
def start_ids():
    ids_engine.start()
    start_watching("/var/log/suricata", handle_suricata_alert)


# =========================
# FLASK ROUTES
# =========================
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/alerts")
def get_alerts():
    return jsonify(alerts)


@app.route("/api/status")
def status():
    return jsonify({
        "total_alerts": len(alerts),
        "ml_loaded": True,
        "engine_running": ids_engine.is_running
    })


# =========================
# MAIN
# =========================
if __name__ == "__main__":
    print("=" * 70)
    print(" HYBRID IDS SYSTEM (Suricata + ML Zero-Day Detection)")
    print("=" * 70)

    t = threading.Thread(target=start_ids, daemon=True)
    t.start()

    app.run(host="0.0.0.0", port=5000, debug=False)
