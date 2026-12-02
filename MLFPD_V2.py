"""
MLFPD_v2.py
------------------------------------------
Production-ready hybrid fraud detection with full explainability and timestamped output.
- Combines ML + rule-based logic.
- Adds fuzzy, fragment, and keyword pattern checks.
- Generates new timestamped CSV for every run (no overwrites).
- Provides ranked reasons, risk labeling, and human-readable explanations.
- Includes interactive Dash dashboard.
"""

import pandas as pd
import numpy as np
import difflib
import datetime
import os
from sklearn.preprocessing import LabelEncoder
from sklearn.feature_extraction.text import TfidfVectorizer
from lightgbm import LGBMClassifier
from scipy.sparse import hstack
import dash
from dash import dcc, html, dash_table
from dash.dependencies import Input, Output
import plotly.express as px

# ---------------- CONFIG ----------------
FILE_REFERENCE = "vo_audit_dis.csv"
FILE_NEW = "vo_audit_new.csv"
timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
OUTPUT_FILE = f"fraud_predictions_{timestamp}.csv"  # Timestamped output
CHUNK_SIZE = 10000
TOP_N = 20

# ---------------- HELPER ----------------
def risk_label(prob):
    if prob >= 0.7:
        return "High"
    elif prob >= 0.4:
        return "Medium"
    return "Low"

def log(msg):
    print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {msg}")

# ---------------- LOAD REFERENCE ----------------
log("Loading reference dataset...")
df_ref = pd.read_csv(FILE_REFERENCE, dtype=str, keep_default_na=False)
df_ref.fillna("", inplace=True)
df_ref["label"] = df_ref["vendor_status"].apply(
    lambda x: 1 if x.strip().upper() == "DISABLED" else 0
)

cat_cols = ["vendor_code", "vendor_name", "vendor_trust_tier"]
for col in cat_cols:
    le = LabelEncoder()
    df_ref[col + "_enc"] = le.fit_transform(df_ref[col])

# Text features
text_features = df_ref["asin_display_name"] + " " + df_ref.get("original_file_name", "")
tfidf = TfidfVectorizer(max_features=500)
X_text = tfidf.fit_transform(text_features)

numeric_cols = []
for col in ["Total apps", "Live apps"]:
    if col in df_ref.columns:
        df_ref[col] = pd.to_numeric(df_ref[col], errors="coerce").fillna(0)
        numeric_cols.append(col)

X = hstack(
    [
        X_text,
        df_ref[[c + "_enc" for c in cat_cols]].values,
        df_ref[numeric_cols].values if numeric_cols else np.zeros((len(df_ref), 1)),
    ]
)
y = df_ref["label"].values

log("Training LightGBM model...")
model = LGBMClassifier(
    n_estimators=200,
    learning_rate=0.1,
    random_state=42,
    n_jobs=-1,
    verbose=-1
)
model.fit(X, y)

binary_set = set(df_ref.get("original_file_name", "").str.lower())
package_set = set(df_ref.get("android_package_name", "").str.lower())
appname_set = set(df_ref["asin_display_name"].str.lower())
vendorname_set = set(df_ref["vendor_name"].str.lower())

# ---------------- PROCESS NEW VENDORS ----------------
log("Processing new vendor data...")
first_batch = True
keywords = ["test", "demo", "deal", "app", "free", "beta", "temp"]
max_rules = 6
row_counter = 0

chunks = pd.read_csv(FILE_NEW, dtype=str, keep_default_na=False, chunksize=CHUNK_SIZE)
for df_new in chunks:
    df_new.fillna("", inplace=True)
    for col in cat_cols:
        le = LabelEncoder()
        df_new[col + "_enc"] = le.fit_transform(df_new[col])

    text_features_new = (
        df_new["asin_display_name"] + " " + df_new.get("original_file_name", "")
    )
    X_text_new = tfidf.transform(text_features_new)

    for col in numeric_cols:
        if col in df_new.columns:
            df_new[col] = pd.to_numeric(df_new[col], errors="coerce").fillna(0)
        else:
            df_new[col] = 0

    X_new = hstack(
        [
            X_text_new,
            df_new[[c + "_enc" for c in cat_cols]].values,
            df_new[numeric_cols].values if numeric_cols else np.zeros((len(df_new), 1)),
        ]
    )

    # ML prediction
    df_new["ML_Prob"] = model.predict_proba(X_new)[:, 1].round(2)

    # ---------------- RULE ENGINE + EXPLANABILITY ----------------
    rule_hits_list, rule_comments_list, explain_list, reason_rank_list = [], [], [], []

    for idx, row in df_new.iterrows():
        hits, comments, explanations, ranks = [], [], [], []

        binary_val = row.get("original_file_name", "").lower()
        pkg_val = row.get("android_package_name", "").lower()
        app_val = row.get("asin_display_name", "").lower()
        vendor_val = row.get("vendor_name", "").lower()

        # 1. Binary match or fragment
        if binary_val in binary_set:
            hits.append("binary_exact")
            comments.append("Binary filename matches disabled vendor")
            explanations.append(
                "High risk: identical binary observed in disabled vendor list."
            )
            ranks.append("Binary Pattern")
        else:
            for frag in [b[-10:] for b in binary_set if len(b) >= 10]:
                if frag in binary_val:
                    hits.append("binary_fragment")
                    comments.append(f"Binary fragment '{frag}' found in filename")
                    explanations.append(
                        f"Medium risk: fragment '{frag}' aligns with known fraud pattern."
                    )
                    ranks.append("Binary Fragment")
                    break

        # 2. Package name match
        if pkg_val in package_set:
            hits.append("package_exact")
            comments.append("Package name reused from disabled vendor")
            explanations.append(
                "High risk: package previously associated with a fraud case."
            )
            ranks.append("Package Reuse")

        # 3. App name fuzzy similarity
        close_app = difflib.get_close_matches(app_val, list(appname_set), n=1, cutoff=0.85)
        if close_app:
            hits.append("app_name_fuzzy")
            comments.append(f"App name similar to '{close_app[0]}'")
            explanations.append(
                "Medium risk: similar app name found in fraud reference."
            )
            ranks.append("App Similarity")

        # 4. Vendor name fuzzy match
        close_vendor = difflib.get_close_matches(
            vendor_val, list(vendorname_set), n=1, cutoff=0.8
        )
        if close_vendor:
            hits.append("vendor_name_fuzzy")
            comments.append(f"Vendor name similar to '{close_vendor[0]}'")
            explanations.append(
                "Low risk: vendor resembles previously disabled vendor."
            )
            ranks.append("Vendor Similarity")

        # 5. Keyword patterns
        for kw in keywords:
            if kw in vendor_val or kw in app_val or kw in binary_val:
                hits.append(f"keyword_{kw}")
                comments.append(f"Contains risky keyword '{kw}'")
                explanations.append(
                    f"Low risk: keyword '{kw}' typically appears in test/fake data."
                )
                ranks.append("Keyword Trigger")
                break

        # 6. ML interpretability
        prob = row.get("ML_Prob", 0)
        if prob >= 0.8:
            explanations.append(
                f"ML model high confidence ({prob:.2f}) supports fraud suspicion."
            )
            ranks.append("Model High Confidence")
        elif prob >= 0.6:
            explanations.append(
                f"ML model moderate confidence ({prob:.2f}). Possible suspicious vendor."
            )
        else:
            explanations.append(
                f"ML model low confidence ({prob:.2f}). Likely benign vendor."
            )

        # Aggregate results
        rule_hits_list.append(";".join(hits))
        rule_comments_list.append("; ".join(comments))
        explain_list.append(" | ".join(explanations))
        reason_rank_list.append("; ".join(set(ranks)) if ranks else "None")

    df_new["Rule_Hits"] = rule_hits_list
    df_new["Rule_Comments"] = rule_comments_list
    df_new["Explanation"] = explain_list
    df_new["Reason_Rank"] = reason_rank_list
    df_new["Rule_Score"] = df_new["Rule_Hits"].apply(
        lambda x: len(x.split(";")) if x else 0
    )
    df_new["Fraud_Probability"] = (
        0.5 * df_new["ML_Prob"] + 0.5 * (df_new["Rule_Score"] / max_rules)
    ).round(2)
    df_new["Risk_Label"] = df_new["Fraud_Probability"].apply(risk_label)

    # ---------------- SAVE RESULTS ----------------
    output_cols = [
        "vendor_code",
        "vendor_name",
        "android_package_name",
        "original_file_name",
        "Fraud_Probability",
        "Risk_Label",
        "Rule_Hits",
        "Rule_Comments",
        "Explanation",
        "Reason_Rank",
    ]

    if first_batch:
        df_new[output_cols].to_csv(OUTPUT_FILE, index=False)
        first_batch = False
    else:
        df_new[output_cols].to_csv(OUTPUT_FILE, index=False, mode="a", header=False)

    row_counter += len(df_new)
    log(f"Processed {row_counter:,} rows — results appended to {OUTPUT_FILE}")

log(f"✅ All predictions saved to: {OUTPUT_FILE}")

# ---------------- DASHBOARD ----------------
df_dashboard = pd.read_csv(OUTPUT_FILE)
app = dash.Dash(__name__)
app.title = "Fraud Vendor Dashboard"

app.layout = html.Div(
    [
        html.H1("Fraud Vendor Dashboard", style={"text-align": "center"}),
        dcc.Graph(id="bar_chart"),
        dcc.Graph(id="hist_chart"),
        html.H3("Top High-Risk Vendors"),
        dash_table.DataTable(
            id="top_vendor_table",
            columns=[
                {"name": i, "id": i}
                for i in [
                    "vendor_code",
                    "vendor_name",
                    "Fraud_Probability",
                    "Rule_Hits",
                    "Risk_Label",
                ]
            ],
            data=[],
            filter_action="native",
            sort_action="native",
            page_size=10,
            style_table={"overflowX": "auto"},
        ),
    ]
)

@app.callback(
    [Output("bar_chart", "figure"),
     Output("hist_chart", "figure"),
     Output("top_vendor_table", "data")],
    [Input("bar_chart", "id")]
)
def update_dashboard(_):
    fig_bar = px.histogram(
        df_dashboard,
        x="Risk_Label",
        color="Risk_Label",
        category_orders={"Risk_Label": ["High", "Medium", "Low"]},
        title="Fraud Risk Distribution",
    )
    fig_hist = px.histogram(
        df_dashboard,
        x="Fraud_Probability",
        nbins=20,
        title="Fraud Probability Distribution",
    )
    top_high = (
        df_dashboard[df_dashboard["Risk_Label"] == "High"]
        .sort_values("Fraud_Probability", ascending=False)
        .head(TOP_N)
    )
    return (
        fig_bar,
        fig_hist,
        top_high[
            ["vendor_code", "vendor_name", "Fraud_Probability", "Rule_Hits", "Risk_Label"]
        ].to_dict("records"),
    )

if __name__ == "__main__":
    log("Launching dashboard...")
    app.run_server(debug=True)
