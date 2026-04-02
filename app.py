# ---------------- GLOBAL QUEUE (MUST BE FIRST) ----------------
from queue import Queue
packet_queue = Queue()

# ---------------- IMPORTS ----------------
import streamlit as st
import pandas as pd
import joblib
from scapy.all import sniff
import threading
import time

from network.features import extract_features
from dl_integration import run_dl_model_with_features

# ---------------- SESSION STATE ----------------
if "running" not in st.session_state:
    st.session_state.running = False
if "logs" not in st.session_state:
    st.session_state.logs = []
if "attacks" not in st.session_state:
    st.session_state.attacks = 0
if "packets" not in st.session_state:
    st.session_state.packets = 0

# ---------------- UI CONFIG ----------------
st.set_page_config(page_title="AI IDS Dashboard", layout="wide")

# ---------------- SIDEBAR ----------------
st.sidebar.title("🛡️ Control Panel")

start = st.sidebar.button("▶ Start IDS")
stop = st.sidebar.button("⏹ Stop IDS")

st.sidebar.markdown("---")
st.sidebar.write(
    "Status:",
    "🟢 Running" if st.session_state.running else "🔴 Stopped"
)

# ---------------- HEADER ----------------
st.markdown(
    "<h1 style='color:#00FFAA;'>🚨 AI Intrusion Detection System</h1>",
    unsafe_allow_html=True
)

# ---------------- METRICS ----------------
col1, col2, col3 = st.columns(3)

col1.metric("📦 Packets", st.session_state.packets)
col2.metric("⚠️ Attacks", st.session_state.attacks)
col3.metric("🧠 Status", "Running" if st.session_state.running else "Stopped")

st.markdown("---")

# ---------------- LAYOUT ----------------
colA, colB = st.columns([2, 1])
log_container = colA.empty()
chart_container = colB.empty()

# ---------------- PACKET PROCESS ----------------
def process_packet(packet):
    try:
        features = extract_features(packet)
        if not features:
            return

        result = run_dl_model_with_features(features)
        packet_queue.put(result)

    except Exception as e:
        print(e)

# ---------------- SNIFFER THREAD ----------------
def start_sniffing():
    sniff(prn=process_packet, store=False)

# ---------------- CONTROL ----------------
if start and not st.session_state.running:
    st.session_state.running = True
    threading.Thread(target=start_sniffing, daemon=True).start()

if stop:
    st.session_state.running = False

# ---------------- UI UPDATE LOOP ----------------
if st.session_state.running:
    while not packet_queue.empty():
        result = packet_queue.get()

        st.session_state.packets += 1

        entry = {
            "Packet": st.session_state.packets,
            "Result": result
        }

        if result == "ATTACK":
            st.session_state.attacks += 1
            entry["Status"] = "⚠️ ATTACK"
        else:
            entry["Status"] = "✅ NORMAL"

        st.session_state.logs.append(entry)

        # Keep last 50 logs
        st.session_state.logs = st.session_state.logs[-50:]

# ---------------- DISPLAY LOGS ----------------
if st.session_state.logs:
    df = pd.DataFrame(st.session_state.logs[::-1])
    log_container.dataframe(df, use_container_width=True)

# ---------------- GRAPH ----------------
if st.session_state.logs:
    chart_data = pd.DataFrame({
        "Attack": [
            1 if log["Status"] == "⚠️ ATTACK" else 0
            for log in st.session_state.logs
        ]
    })

    chart_container.line_chart(chart_data)

# ---------------- REFRESH ----------------
time.sleep(1)
st.rerun()