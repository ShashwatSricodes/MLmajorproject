def extract_features(packet):
    features = {}

    if packet.haslayer("IP"):
        features["Packet Length"] = len(packet)

    if packet.haslayer("TCP"):
        features["Protocol"] = 6
        features["Source Port"] = packet["TCP"].sport
        features["Destination Port"] = packet["TCP"].dport

    elif packet.haslayer("UDP"):
        features["Protocol"] = 17
        features["Source Port"] = packet["UDP"].sport
        features["Destination Port"] = packet["UDP"].dport

    else:
        features["Protocol"] = 0

    return features