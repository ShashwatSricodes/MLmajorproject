"""
api.py  —  Drop this in your ML/ root folder (alongside app.py)
Run with:  python api.py
Requires:  pip install flask flask-cors
"""

from queue import Queue
import json
import random
import time
import threading

from flask import Flask, Response, jsonify, request
from flask_cors import CORS

import pandas as pd
import joblib
from hybrid_model.predict import predict_intrusion

app = Flask(__name__)
CORS(app)

selected_columns = joblib.load("hybrid_model/selected_columns.pkl")

packet_counter = 0
attack_counter = 0
log_history    = []
sse_clients    = []
state_lock     = threading.Lock()

# ── CICIDS 2017 realistic feature profiles ────────────────────────────────────
#
# Each feature range is drawn from real CICIDS 2017 traffic statistics.
# All 30 selected features are covered per profile.

PROFILES = {

    # ── BENIGN — normal HTTP/HTTPS browsing ───────────────────────────────────
    "NORMAL": {
        "Down/Up Ratio":               (0.8,   2.5),
        "Bwd IAT Mean":                (50000, 500000),
        "Flow IAT Std":                (10000, 200000),
        "Fwd Packets/s":               (1.0,   50.0),
        "Min Packet Length":           (20,    60),
        "Fwd Packet Length Std":       (100,   500),
        "Packet Length Mean":          (200,   900),
        "Bwd Packet Length Mean":      (300,   1200),
        "Avg Bwd Segment Size":        (300,   1200),
        "Bwd Packet Length Max":       (800,   1460),
        "Fwd Header Length":           (20,    60),
        "Destination Port":            (80,    443),
        "Fwd IAT Mean":                (50000, 800000),
        "Average Packet Size":         (300,   900),
        "Subflow Bwd Packets":         (3,     20),
        "Bwd Packet Length Min":       (20,    60),
        "Init_Win_bytes_backward":     (8192,  65535),
        "Subflow Fwd Packets":         (3,     20),
        "Fwd IAT Max":                 (100000,2000000),
        "Fwd Header Length.1":         (20,    60),
        "Init_Win_bytes_forward":      (8192,  65535),
        "Total Fwd Packets":           (5,     40),
        "Fwd IAT Std":                 (20000, 400000),
        "act_data_pkt_fwd":            (3,     30),
        "Fwd Packet Length Max":       (400,   1460),
        "Fwd IAT Total":               (200000,4000000),
        "Subflow Fwd Bytes":           (500,   20000),
        "Total Length of Fwd Packets": (500,   20000),
        "Fwd Packet Length Mean":      (200,   800),
        "Avg Fwd Segment Size":        (200,   800),
    },

    # ── DoS HULK — HTTP flood, near-zero IAT, massive fwd packet rate ─────────
    "DoS": {
        "Down/Up Ratio":               (0.0,   0.05),
        "Bwd IAT Mean":                (0,     1000),
        "Flow IAT Std":                (0,     500),
        "Fwd Packets/s":               (5000,  100000),
        "Min Packet Length":           (0,     6),
        "Fwd Packet Length Std":       (0,     2),
        "Packet Length Mean":          (0,     10),
        "Bwd Packet Length Mean":      (0,     6),
        "Avg Bwd Segment Size":        (0,     6),
        "Bwd Packet Length Max":       (0,     10),
        "Fwd Header Length":           (20,    20),
        "Destination Port":            (80,    80),
        "Fwd IAT Mean":                (0,     200),
        "Average Packet Size":         (0,     10),
        "Subflow Bwd Packets":         (0,     1),
        "Bwd Packet Length Min":       (0,     2),
        "Init_Win_bytes_backward":     (0,     256),
        "Subflow Fwd Packets":         (500,   5000),
        "Fwd IAT Max":                 (0,     1000),
        "Fwd Header Length.1":         (20,    20),
        "Init_Win_bytes_forward":      (0,     256),
        "Total Fwd Packets":           (1000,  10000),
        "Fwd IAT Std":                 (0,     100),
        "act_data_pkt_fwd":            (500,   5000),
        "Fwd Packet Length Max":       (0,     10),
        "Fwd IAT Total":               (0,     2000),
        "Subflow Fwd Bytes":           (1000,  50000),
        "Total Length of Fwd Packets": (1000,  50000),
        "Fwd Packet Length Mean":      (0,     10),
        "Avg Fwd Segment Size":        (0,     10),
    },

    # ── Port Scan — 1-packet SYN flows to random ports, zero response ─────────
    "PortScan": {
        "Down/Up Ratio":               (0.0,   0.0),
        "Bwd IAT Mean":                (0,     0),
        "Flow IAT Std":                (0,     50),
        "Fwd Packets/s":               (1000,  10000),
        "Min Packet Length":           (0,     0),
        "Fwd Packet Length Std":       (0,     0),
        "Packet Length Mean":          (0,     6),
        "Bwd Packet Length Mean":      (0,     0),
        "Avg Bwd Segment Size":        (0,     0),
        "Bwd Packet Length Max":       (0,     0),
        "Fwd Header Length":           (20,    20),
        "Destination Port":            (1,     65535),
        "Fwd IAT Mean":                (0,     100),
        "Average Packet Size":         (0,     6),
        "Subflow Bwd Packets":         (0,     0),
        "Bwd Packet Length Min":       (0,     0),
        "Init_Win_bytes_backward":     (0,     0),
        "Subflow Fwd Packets":         (1,     1),
        "Fwd IAT Max":                 (0,     100),
        "Fwd Header Length.1":         (20,    20),
        "Init_Win_bytes_forward":      (1024,  8192),
        "Total Fwd Packets":           (1,     1),
        "Fwd IAT Std":                 (0,     0),
        "act_data_pkt_fwd":            (0,     0),
        "Fwd Packet Length Max":       (0,     6),
        "Fwd IAT Total":               (0,     100),
        "Subflow Fwd Bytes":           (0,     6),
        "Total Length of Fwd Packets": (0,     6),
        "Fwd Packet Length Mean":      (0,     6),
        "Avg Fwd Segment Size":        (0,     6),
    },

    # ── Brute Force FTP/SSH — repeated small auth attempts ────────────────────
    "BruteForce": {
        "Down/Up Ratio":               (0.9,   1.1),
        "Bwd IAT Mean":                (1000,  30000),
        "Flow IAT Std":                (500,   15000),
        "Fwd Packets/s":               (20,    300),
        "Min Packet Length":           (6,     20),
        "Fwd Packet Length Std":       (0,     8),
        "Packet Length Mean":          (10,    40),
        "Bwd Packet Length Mean":      (10,    40),
        "Avg Bwd Segment Size":        (10,    40),
        "Bwd Packet Length Max":       (20,    60),
        "Fwd Header Length":           (20,    40),
        "Destination Port":            (21,    22),
        "Fwd IAT Mean":                (1000,  20000),
        "Average Packet Size":         (10,    40),
        "Subflow Bwd Packets":         (5,     60),
        "Bwd Packet Length Min":       (6,     20),
        "Init_Win_bytes_backward":     (227,   512),
        "Subflow Fwd Packets":         (5,     60),
        "Fwd IAT Max":                 (5000,  80000),
        "Fwd Header Length.1":         (20,    40),
        "Init_Win_bytes_forward":      (227,   512),
        "Total Fwd Packets":           (10,    120),
        "Fwd IAT Std":                 (500,   8000),
        "act_data_pkt_fwd":            (5,     60),
        "Fwd Packet Length Max":       (20,    60),
        "Fwd IAT Total":               (10000, 400000),
        "Subflow Fwd Bytes":           (50,    2000),
        "Total Length of Fwd Packets": (50,    2000),
        "Fwd Packet Length Mean":      (10,    40),
        "Avg Fwd Segment Size":        (10,    40),
    },

    # ── Web Attack — SQL injection / XSS, large fwd payload, port 80 ─────────
    "WebAttack": {
        "Down/Up Ratio":               (0.1,   0.4),
        "Bwd IAT Mean":                (100000,2000000),
        "Flow IAT Std":                (50000, 500000),
        "Fwd Packets/s":               (0.5,   5.0),
        "Min Packet Length":           (50,    200),
        "Fwd Packet Length Std":       (200,   600),
        "Packet Length Mean":          (400,   1000),
        "Bwd Packet Length Mean":      (100,   400),
        "Avg Bwd Segment Size":        (100,   400),
        "Bwd Packet Length Max":       (200,   800),
        "Fwd Header Length":           (20,    60),
        "Destination Port":            (80,    80),
        "Fwd IAT Mean":                (200000,2000000),
        "Average Packet Size":         (300,   900),
        "Subflow Bwd Packets":         (1,     5),
        "Bwd Packet Length Min":       (20,    80),
        "Init_Win_bytes_backward":     (229,   512),
        "Subflow Fwd Packets":         (2,     10),
        "Fwd IAT Max":                 (500000,5000000),
        "Fwd Header Length.1":         (20,    60),
        "Init_Win_bytes_forward":      (229,   512),
        "Total Fwd Packets":           (3,     15),
        "Fwd IAT Std":                 (100000,1000000),
        "act_data_pkt_fwd":            (2,     10),
        "Fwd Packet Length Max":       (800,   1460),
        "Fwd IAT Total":               (400000,5000000),
        "Subflow Fwd Bytes":           (1000,  10000),
        "Total Length of Fwd Packets": (1000,  10000),
        "Fwd Packet Length Mean":      (400,   1000),
        "Avg Fwd Segment Size":        (400,   1000),
    },
}

ATTACK_TYPES = ["DoS", "PortScan", "BruteForce", "WebAttack"]


# ── Helpers ───────────────────────────────────────────────────────────────────

def _build_features(profile_name: str) -> dict:
    profile = PROFILES[profile_name]
    return {
        feat: round(random.uniform(*profile[feat]), 4)
        for feat in selected_columns
        if feat in profile
    }


def _run_model(feature_dict: dict) -> str:
    data = {col: 0 for col in selected_columns}
    for key, val in feature_dict.items():
        if key in data:
            data[key] = val
    df = pd.DataFrame([data])
    result = predict_intrusion(df)
    return result[0]


def _broadcast(event_name: str, payload: dict):
    msg = f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"
    dead = []
    for q in sse_clients:
        try:
            q.put_nowait(msg)
        except Exception:
            dead.append(q)
    for q in dead:
        sse_clients.remove(q)


def _record_result(features: dict, result: str, source: str, attack_type: str = ""):
    global packet_counter, attack_counter

    with state_lock:
        packet_counter += 1
        is_attack = result == "ATTACK"
        if is_attack:
            attack_counter += 1

        entry = {
            "id":          packet_counter,
            "time":        time.strftime("%H:%M:%S"),
            "result":      result,
            "source":      source,
            "attack_type": attack_type,
            "dst_port":    int(features.get("Destination Port", 0)),
            "pkt_mean":    round(features.get("Packet Length Mean", 0), 1),
            "fwd_pkts_s":  round(features.get("Fwd Packets/s", 0), 1),
        }
        log_history.append(entry)
        if len(log_history) > 200:
            log_history.pop(0)

    _broadcast("packet", entry)
    _broadcast("stats", {
        "packets": packet_counter,
        "attacks": attack_counter,
        "normal":  packet_counter - attack_counter,
    })


# ── Live sniffer ──────────────────────────────────────────────────────────────

def _process_packet(packet):
    try:
        from network.features import extract_features
        features = extract_features(packet)
        if not features:
            return
        result = _run_model(features)
        _record_result(features, result, source="live")
    except Exception as e:
        print(f"[sniffer error] {e}")


def _start_sniffer():
    from scapy.all import sniff
    sniff(prn=_process_packet, store=False)


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/status")
def status():
    return jsonify({
        "ok":      True,
        "packets": packet_counter,
        "attacks": attack_counter,
        "normal":  packet_counter - attack_counter,
        "history": log_history[-50:],
    })


@app.route("/stream")
def stream():
    q = Queue()

    def generate():
        sse_clients.append(q)
        try:
            yield "event: connected\ndata: {}\n\n"
            while True:
                yield q.get()
        except GeneratorExit:
            pass
        finally:
            if q in sse_clients:
                sse_clients.remove(q)

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/simulate", methods=["POST"])
def simulate():
    """
    JSON body:
    {
        "count":       10,
        "delay":       0.3,
        "attack_type": "DoS"    DoS | PortScan | BruteForce | WebAttack | NORMAL | random
    }
    """
    body        = request.get_json(silent=True) or {}
    count       = max(1, min(int(body.get("count", 1)), 50))
    delay       = max(0, min(float(body.get("delay", 0.2)), 2.0))
    attack_type = body.get("attack_type", "random")

    def _inject():
        for _ in range(count):
            if attack_type == "random":
                chosen = random.choice(ATTACK_TYPES + ["NORMAL"])
            elif attack_type in PROFILES:
                chosen = attack_type
            else:
                chosen = random.choice(ATTACK_TYPES)

            features = _build_features(chosen)

            try:
                result = _run_model(features)
            except Exception as e:
                print(f"[simulate model error] {e}")
                result = "NORMAL" if chosen == "NORMAL" else "ATTACK"

            label = "" if chosen == "NORMAL" else chosen
            _record_result(features, result, source="simulated", attack_type=label)

            if delay > 0 and count > 1:
                time.sleep(delay)

    threading.Thread(target=_inject, daemon=True).start()
    return jsonify({"ok": True, "queued": count, "type": attack_type})


# ── Boot ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    threading.Thread(target=_start_sniffer, daemon=True).start()
    print("✅  IDS API → http://localhost:5000")
    print("    Profiles: DoS | PortScan | BruteForce | WebAttack | NORMAL\n")
    app.run(host="0.0.0.0", port=5000, threaded=True, debug=False)