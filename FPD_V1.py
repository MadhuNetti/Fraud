"""
fraud_detection.py

Purpose:
- Learn fraud patterns from a reference file of disabled vendors/apps
- Score new vendors/apps for potential fraud
- Output a CSV with risk scores and reasons

Usage:
- Place your historical disabled vendors CSV (reference file) and new vendors CSV in the same folder
- Update FILE_REFERENCE and FILE_NEW below
- Run: python fraud_detection.py
"""

import pandas as pd
import numpy as np
import re

# ---------------- CONFIG ----------------
FILE_REFERENCE = "vo_audit_dis.csv"  # historical disabled vendors
FILE_NEW = "vo_audit_new.csv"            # new vendors to score
OUTPUT_FILE = "fraud_predictions.csv"

# Columns to normalize for comparison
BINARY_COL = "original_file_name"
PACKAGE_COL = "android_package_name"
APP_NAME_COL = "asin_display_name"
VENDOR_NAME_COL = "vendor_name"
COUNTRY_COL = "country"  # optional, if available in your dataset

# Risk weights
WEIGHT_BINARY = 40
WEIGHT_PACKAGE = 30
WEIGHT_APP_NAME = 20
WEIGHT_VENDOR = 10
WEIGHT_CREATION_DATE = 5  # optional temporal pattern

# Risk labels
def risk_label(score):
    if score >= 70:
        return "High"
    elif score >= 40:
        return "Medium"
    return "Low"

# ---------------------------------------

def normalize_text(text):
    if pd.isna(text) or text is None:
        return ""
    text = str(text).lower()
    text = re.sub(r'\s+', ' ', text).strip()
    return text

def extract_binary_fragments(binary_list, top_k=200):
    """
    Extract common suffixes/fragments from binary filenames
    """
    fragments = set()
    for b in binary_list:
        if not b:
            continue
        b_norm = normalize_text(b)
        # take last 10 characters as a fragment
        fragments.add(b_norm[-10:])
        # also split by _ or . and take last part
        parts = re.split(r'[_\.]', b_norm)
        if parts:
            fragments.add(parts[-1])
    return fragments

def main():
    # Load reference and new data
    df_ref = pd.read_csv(FILE_REFERENCE, dtype=str, keep_default_na=False)
    df_new = pd.read_csv(FILE_NEW, dtype=str, keep_default_na=False)

    print(f"Reference data rows: {len(df_ref)}")
    print(f"New data rows: {len(df_new)}")

    # Normalize relevant columns
    for col in [BINARY_COL, PACKAGE_COL, APP_NAME_COL, VENDOR_NAME_COL]:
        df_ref[col+"_norm"] = df_ref[col].apply(normalize_text)
        df_new[col+"_norm"] = df_new[col].apply(normalize_text)

    # Extract patterns from reference data
    binary_patterns = extract_binary_fragments(df_ref[BINARY_COL].tolist())
    package_names = set(df_ref[PACKAGE_COL+"_norm"].tolist())
    vendor_names = set(df_ref[VENDOR_NAME_COL+"_norm"].tolist())
    app_names_ref = set(df_ref[APP_NAME_COL+"_norm"].tolist())

    # Score each new vendor/app
    results = []
    for idx, row in df_new.iterrows():
        score = 0
        matched_patterns = []
        comments = []

        # Binary filename match
        binary_val = row[BINARY_COL+"_norm"]
        if binary_val in [normalize_text(x) for x in df_ref[BINARY_COL].tolist()]:
            score += WEIGHT_BINARY
            matched_patterns.append("binary_exact")
            comments.append("Binary filename exactly matches known fraud binary")
        else:
            for frag in binary_patterns:
                if frag in binary_val:
                    score += WEIGHT_BINARY * 0.7
                    matched_patterns.append("binary_fragment")
                    comments.append(f"Binary fragment '{frag}' matched reference")
                    break

        # Package name match
        pkg = row[PACKAGE_COL+"_norm"]
        if pkg in package_names:
            score += WEIGHT_PACKAGE
            matched_patterns.append("package_exact")
            comments.append("Package name seen in fraud reference")

        # App name similarity (exact for now)
        app_name = row[APP_NAME_COL+"_norm"]
        if app_name in app_names_ref:
            score += WEIGHT_APP_NAME
            matched_patterns.append("app_name_match")
            comments.append("App name exactly matches reference fraud app")

        # Vendor name match
        vendor = row[VENDOR_NAME_COL+"_norm"]
        if vendor in vendor_names:
            score += WEIGHT_VENDOR
            matched_patterns.append("vendor_name_match")
            comments.append("Vendor name matches reference fraud vendor")

        # Cap score 0-100
        score = max(0, min(100, score))
        risk = risk_label(score)

        results.append({
            "vendor_code": row.get("vendor_code", ""),
            "vendor_name": row.get("vendor_name", ""),
            "android_package_name": row.get(PACKAGE_COL, ""),
            "binary_file_name": row.get(BINARY_COL, ""),
            "Risk_Score": round(score,2),
            "Risk_Label": risk,
            "Matched_Patterns": ";".join(matched_patterns),
            "Comments": " | ".join(comments)
        })

    df_out = pd.DataFrame(results)
    df_out = df_out.sort_values("Risk_Score", ascending=False).reset_index(drop=True)
    df_out.to_csv(OUTPUT_FILE, index=False)
    print(f"Fraud predictions saved to: {OUTPUT_FILE}")
    print("Top 10 results:")
    print(df_out.head(10).to_string(index=False))

if __name__ == "__main__":
    main()
