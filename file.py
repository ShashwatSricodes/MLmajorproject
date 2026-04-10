import joblib
cols = joblib.load("hybrid_model/selected_columns.pkl")
print(list(cols))