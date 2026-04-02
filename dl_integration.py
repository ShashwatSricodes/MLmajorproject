import pandas as pd
import joblib
from hybrid_model.predict import predict_intrusion

selected_columns = joblib.load("hybrid_model/selected_columns.pkl")

def run_dl_model_with_features(feature_dict):
    # Create full feature structure
    data = {col: 0 for col in selected_columns}

    # Fill available values
    for key in feature_dict:
        if key in data:
            data[key] = feature_dict[key]

    df = pd.DataFrame([data])

    result = predict_intrusion(df)

    return result[0]