import numpy as np
import pandas as pd
import joblib
import json
from tensorflow.keras.models import load_model

# Load models once at import time
autoencoder    = load_model("hybrid_model/autoencoder.keras")
xgb            = joblib.load("hybrid_model/xgb_model.pkl")
scaler         = joblib.load("hybrid_model/scaler.pkl")
selected_columns = joblib.load("hybrid_model/selected_columns.pkl")

with open("hybrid_model/threshold.json") as f:
    threshold = json.load(f)["threshold"]


def predict_intrusion(df: pd.DataFrame) -> list:
    """
    Accepts a DataFrame with at least the selected_columns present.
    Returns a list of 'ATTACK' / 'NORMAL' strings, one per valid input row.
    """

    # ── 1. Select & clean ────────────────────────────────────────────────────
    df = df[selected_columns].copy()
    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    # Fill NaN with 0 instead of dropping — dropping silently loses rows
    # and causes the empty-result bug when the simulator sends sparse features.
    df.fillna(0, inplace=True)

    if df.empty:
        return []

    # ── 2. Scale ─────────────────────────────────────────────────────────────
    data = scaler.transform(df)

    # ── 3. Autoencoder reconstruction error ──────────────────────────────────
    recon    = autoencoder.predict(data, verbose=0)
    dl_error = np.mean(np.square(data - recon), axis=1)   # shape (n,)

    # Safe normalisation — when n=1 (or all errors identical) max==min → 0/0.
    # Use the trained threshold as the reference point instead:
    #   score = error / (2 * threshold)  capped at [0, 1]
    # This preserves the relative scale even for a single packet.
    dl_range = dl_error.max() - dl_error.min()
    if dl_range > 1e-10:
        dl_score = (dl_error - dl_error.min()) / dl_range
    else:
        # Single packet (or all identical): compare against trained threshold
        dl_score = np.clip(dl_error / (2.0 * threshold + 1e-10), 0.0, 1.0)

    # ── 4. XGBoost probability ────────────────────────────────────────────────
    ml_prob = xgb.predict_proba(data)[:, 1]   # probability of ATTACK class

    # ── 5. Hybrid decision ────────────────────────────────────────────────────
    final_score = 0.5 * dl_score + 0.5 * ml_prob
    predictions = ["ATTACK" if s > 0.5 else "NORMAL" for s in final_score]

    return predictions