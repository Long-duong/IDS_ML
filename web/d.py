from flask import Flask, render_template, jsonify
from flask_socketio import SocketIO, emit
from flask_cors import CORS
import sys, os, json, subprocess, time, warnings
from datetime import datetime
from threading import Thread, Lock
from collections import defaultdict
import numpy as np

# ================= BASIC SETUP =================
warnings.filterwarnings("ignore", category=UserWarning)
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

app = Flask(__name__)
app.config['SECRET_KEY'] = 'change-this'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

eve_log_path = "/var/log/suricata/eve.json"
monitoring = False

# ================= STATS =================
stats_lock = Lock()
stats = {
    "total_alerts": 0,
    "critical": 0,
    "warning": 0,
    "info": 0,
    "ml_only": 0,
    "suricata_only": 0,
    "both": 0,
}

blocked_ips = set()

# ================= CACHE =================
analysis_cache = defaultdict(dict)
cache_lock = Lock()

# ================= ML ENGINE =================
ml_available = False
try:
    import joblib
    model_path = "../models"
    ml_model = joblib.load(f"{model_path}/rf_model.pkl")
    ml_scaler = joblib.load(f"{model_path}/scaler.pkl")
    ml_label_encoder = joblib.load(f"{model_path}/label_encoder.pkl")
    ml_available = True
    print("[✓] ML Engine Loaded")
except:
    print("[!] ML disabled")

# ================= FEATURE EXTRACTION =================
def extract_features(event):
    try:
        flow = event.get("flow", {})
        features = [
            int(event.get("src_port", 0)),
            int(event.get("dest_port", 0)),
            17 if event.get("proto") == "UDP" else 6,
            float(flow.get("pkts_toserver", 0)),
            float(flow.get("pkts_toclient", 0)),
            float(flow.get("bytes_toserver", 0)),
            float(flow.get("bytes_toclient", 0)),
        ]
        while len(features) < 78:
            features.append(0.0)
        return np.array(features).reshape(1, -1)
    except:
        return None

# ================= ML ANALYSIS =================
def ml_engine(event, flow_id):
    if not ml_available:
        return

    features = extract_features(event)
    if features is None:
        return

    X = ml_scaler.transform(features)
    pred = ml_model.predict(X)[0]
    probs = ml_model.predict_proba(X)[0]
    conf = float(np.max(probs))
    label = ml_label_encoder.inverse_transform([pred])[0]

    if label == "BENIGN":
        return  # 🚫 bỏ BENIGN

    severity = "critical" if conf > 0.85 else "warning"

    with cache_lock:
        analysis_cache[flow_id]["ML"] = {
            "label": label,
            "confidence": conf,
            "severity": severity,
        }

# ================= SURICATA ANALYSIS =================
def suricata_engine(event, flow_id):
    if event.get("event_type") != "alert":
        return

    alert = event.get("alert", {})
    sev_map = {1: "critical", 2: "warning", 3: "info"}

    with cache_lock:
        analysis_cache[flow_id]["SURICATA"] = {
            "signature": alert.get("signature"),
            "category": alert.get("category"),
            "severity": sev_map.get(alert.get("severity", 3), "info"),
        }

# ================= CORRELATION =================
def correlate(flow_id, event, timeout=1.2):
    start = time.time()

    while time.time() - start < timeout:
        with cache_lock:
            if flow_id in analysis_cache:
                res = analysis_cache[flow_id]
                if "ML" in res or "SURICATA" in res:
                    del analysis_cache[flow_id]
                    return build_final_alert(event, res)
        time.sleep(0.05)

    return None

# ================= FINAL DECISION =================
def build_final_alert(event, res):
    ml = res.get("ML")
    sur = res.get("SURICATA")

    # 🚫 Không có gì đáng báo
    if not ml and not sur:
        return None

    severity_rank = {"critical": 3, "warning": 2, "info": 1}
    final_sev = max(
        severity_rank.get(ml["severity"], 1) if ml else 1,
        severity_rank.get(sur["severity"], 1) if sur else 1,
    )

    final_severity = [k for k, v in severity_rank.items() if v == final_sev][0]

    detection = "BOTH" if ml and sur else "ML_ONLY" if ml else "SURICATA_ONLY"

    alert = {
        "time": event.get("timestamp"),
        "src": event.get("src_ip"),
        "dst": event.get("dest_ip"),
        "protocol": event.get("proto"),
        "ml": ml,
        "suricata": sur,
        "severity": final_severity,
        "detection": detection,
    }

    return alert

# ================= EMIT =================
def emit_alert(alert):
    with stats_lock:
        stats["total_alerts"] += 1
        stats[alert["severity"]] += 1
        stats[alert["detection"].lower()] += 1

    print("=" * 90)
    print(f"[{alert['severity'].upper()}] {alert['src']} → {alert['dst']}")
    print(f" Detection : {alert['detection']}")

    if alert["ml"]:
        print(f" ML        : {alert['ml']['label']} ({alert['ml']['confidence']*100:.1f}%)")
    else:
        print(" ML        : N/A")

    if alert["suricata"]:
        print(f" Suricata  : {alert['suricata']['category']} | {alert['suricata']['signature']}")
    else:
        print(" Suricata  : N/A")

    print("=" * 90)

    socketio.emit("new_alert", alert)
    socketio.emit("stats_update", stats)

# ================= PIPELINE =================
def process_line(line):
    try:
        event = json.loads(line)
        if "src_ip" not in event:
            return

        flow_id = f"{event.get('flow_id','')}_{event.get('timestamp','')}"

        Thread(target=ml_engine, args=(event, flow_id), daemon=True).start()
        Thread(target=suricata_engine, args=(event, flow_id), daemon=True).start()

        alert = correlate(flow_id, event)
        if alert:
            emit_alert(alert)

    except:
        pass

# ================= LOG TAIL =================
def tail_log():
    global monitoring
    with open(eve_log_path) as f:
        f.seek(0, 2)
        while monitoring:
            line = f.readline()
            if line:
                process_line(line)
            else:
                time.sleep(0.1)

# ================= FLASK =================
@app.route("/")
def index():
    return render_template("index.html")

@socketio.on("start_monitoring")
def start():
    global monitoring
    monitoring = True
    Thread(target=tail_log, daemon=True).start()

# ================= MAIN =================
if __name__ == "__main__":
    print("\n=== PARALLEL IDS – FINAL VERSION ===\n")
    socketio.run(app, host="0.0.0.0", port=5000, allow_unsafe_werkzeug=True)
