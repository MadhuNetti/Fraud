"""
MLFPD_V3.py
Fully polished version:
- Upload CSV
- Run fraud detection
- Auto + manual download of prediction CSV
- Success animation and visual polish
"""

import base64, io, datetime, difflib
import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder
from sklearn.feature_extraction.text import TfidfVectorizer
from lightgbm import LGBMClassifier
from scipy.sparse import hstack
from dash import Dash, dcc, html, Input, Output, State
import dash_bootstrap_components as dbc
import plotly.express as px

# ---------------- PRELOAD MODEL ----------------
REF_FILE = "vo_audit_dis.csv"
df_ref = pd.read_csv(REF_FILE, dtype=str, keep_default_na=False)
df_ref.fillna("", inplace=True)
df_ref["label"] = df_ref["vendor_status"].apply(lambda x: 1 if x.upper()=="DISABLED" else 0)

cat_cols = ["vendor_code","vendor_name","vendor_trust_tier"]
for c in cat_cols:
    le = LabelEncoder()
    df_ref[c+"_enc"] = le.fit_transform(df_ref[c])

text_features = df_ref["asin_display_name"] + " " + df_ref.get("original_file_name","")
tfidf = TfidfVectorizer(max_features=300)
X_text = tfidf.fit_transform(text_features)
X = hstack([X_text, df_ref[[c+"_enc" for c in cat_cols]]])
y = df_ref["label"].values

model = LGBMClassifier(n_estimators=150, learning_rate=0.1, random_state=42, n_jobs=-1, verbose=-1)
model.fit(X, y)

binary_set  = set(df_ref.get("original_file_name","").str.lower())
package_set = set(df_ref.get("android_package_name","").str.lower())
appname_set = set(df_ref["asin_display_name"].str.lower())
vendorname_set = set(df_ref["vendor_name"].str.lower())
keywords = ["test","demo","deal","app","free","beta","temp"]
max_rules = 6

# ---------------- LOGIC ----------------
def run_fraud_prediction(df_new):
    df_new.fillna("", inplace=True)
    cat_cols_local = ["vendor_code","vendor_name","vendor_trust_tier"]
    for c in cat_cols_local:
        if c not in df_new.columns:
            df_new[c] = ""
        le = LabelEncoder()
        df_new[c + "_enc"] = le.fit_transform(df_new[c])

# ---------------- MAIN ENTRY ----------------
if __name__ == "__main__":
    import socket

    # Print startup info with your local IP
    local_ip = socket.gethostbyname(socket.gethostname())
    print("\n==========================================")
    print("✅ FRAUD DETECTION PORTAL IS STARTING")
    print(f"➡️  Local Access   : http://127.0.0.1:8050")
    print(f"➡️  Network Access : http://{local_ip}:8050")
    print("==========================================\n")

    # Start the Dash web app
    app.run(host="0.0.0.0", port=8050, debug=False)
