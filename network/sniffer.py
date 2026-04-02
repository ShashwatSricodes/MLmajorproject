from scapy.all import sniff
from network.features import extract_features
from dl_integration import run_dl_model_with_features

def process_packet(packet):
    try:
        features = extract_features(packet)

        if not features:
            return

        result = run_dl_model_with_features(features)

        print("Prediction:", result)

        if result == "ATTACK":
            print("⚠️ ALERT: Attack detected!")

    except Exception as e:
        print("Error:", e)


def start_sniffing():
    print("Starting IDS...\n")
    sniff(prn=process_packet, store=False)