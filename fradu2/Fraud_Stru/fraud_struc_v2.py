import pandas as pd
import math
import re
import os
from datetime import datetime
from collections import Counter
from rapidfuzz import fuzz


# -------------------------
# COUNTRY RISK
# -------------------------
COUNTRY_RISK = {
    "PH": 25, "MA": 25, "EG": 25,
    "VN": 20, "ID": 20, "BD": 20,
    "PK": 15, "NG": 15, "UA": 15,
    "DE": 5, "US": 5, "IN": 5,
}


def safe(x):
    return str(x) if pd.notna(x) else ""


def get_country_risk(country):
    return COUNTRY_RISK.get(safe(country).upper(), 0)


# -------------------------
# CORE RULES
# -------------------------
def entropy(text):
    text = safe(text)
    if not text:
        return 0
    probs = [text.count(c)/len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in probs)


def random_pattern(x):
    return bool(re.search(r'[a-zA-Z0-9]{8,}', safe(x)))


def numeric_ratio(x):
    x = safe(x)
    return sum(c.isdigit() for c in x)/len(x) if x else 0


def prefix_mismatch(v, p):
    return safe(v).lower().replace(" ", "") not in safe(p).lower()


def synthetic_vendor(v):
    v = safe(v)
    return bool(re.search(r'\d{3,}', v)) or len(v) < 4


def too_many_segments(p):
    return len(safe(p).split('.')) > 5


def repeated_pkg(p):
    parts = safe(p).split('.')
    return len(parts) != len(set(parts))


def numeric_cluster(p):
    return bool(re.search(r'\d{3,}', safe(p)))


# -------------------------
# VENDOR FEATURES
# -------------------------
def build_vendor_features(df):
    features = {}

    for vendor, group in df.groupby("vendor_name"):
        pkgs = group["android_package_name"].astype(str).tolist()

        prefixes = [".".join(p.split('.')[:3]) for p in pkgs]
        prefix_count = Counter(prefixes).most_common(1)[0][1] if prefixes else 0

        normalized = [re.sub(r'\d+', '', p) for p in pkgs]
        template_count = Counter(normalized).most_common(1)[0][1] if normalized else 0

        features[vendor] = {
            "count": len(pkgs),
            "prefix": prefix_count,
            "template": template_count
        }

    return features


# -------------------------
# DISABLED MEMORY
# -------------------------
def get_disabled_file():
    if not os.path.exists("disabled"):
        return None
    files = [f for f in os.listdir("disabled") if f.endswith(".csv")]
    if not files:
        return None
    files.sort(reverse=True)
    return os.path.join("disabled", files[0])


def build_memory(df):
    vendors = set(df["vendor_name"].astype(str).str.lower())
    pkgs = set(".".join(p.split('.')[:3]).lower() for p in df["android_package_name"].astype(str))
    return vendors, pkgs


def vendor_sim(v, mem):
    v = safe(v).lower()
    return any(fuzz.ratio(v, x) > 85 for x in mem)


def pkg_sim(p, mem):
    base = ".".join(safe(p).split('.')[:3]).lower()
    return any(fuzz.ratio(base, x) > 90 for x in mem)


# -------------------------
# CLUSTER
# -------------------------
def build_clusters(df):
    df["last_submission_date_utc"] = pd.to_datetime(df["last_submission_date_utc"], errors='coerce')

    clusters = {}
    for d, group in df.groupby("last_submission_date_utc"):
        bases = [".".join(str(p).split('.')[:3]) for p in group["android_package_name"]]
        clusters[d] = max(Counter(bases).values()) if bases else 0

    return clusters


# -------------------------
# SCORING
# -------------------------
def score(row, vf, mem_v, mem_p, clusters):
    name = safe(row["asin_display_name"])
    pkg = safe(row["android_package_name"])
    vendor = safe(row["vendor_name"])
    country = safe(row["vendor_country"]).upper()
    tier = safe(row["vendor_trust_tier"]).strip().upper()
    date = pd.to_datetime(row["last_submission_date_utc"], errors='coerce')

    s = 0

    if entropy(name + pkg) > 4: s += 25
    if random_pattern(pkg): s += 20
    if numeric_ratio(pkg) > 0.3: s += 15
    if prefix_mismatch(vendor, pkg): s += 20
    if synthetic_vendor(vendor): s += 20

    if too_many_segments(pkg): s += 25
    if repeated_pkg(pkg): s += 30
    if numeric_cluster(pkg): s += 20

    v = vf.get(vendor, {})
    if v.get("count", 0) >= 5: s += 15
    if v.get("prefix", 0) >= 3: s += 20
    if v.get("template", 0) >= 3: s += 25

    if vendor_sim(vendor, mem_v): s += 25
    if pkg_sim(pkg, mem_p): s += 30

    s += get_country_risk(country)

    c = clusters.get(date, 0)
    if c >= 10: s += 30
    elif c >= 5: s += 20
    # CAP SCORE
    s = min(s, 100)

    return s, tier


# -------------------------
# CLASSIFY
# -------------------------
def classify(score, tier):
    tier = tier.strip().upper()
    if tier in ["GOLD", "PLATINUM"]:
        return "LOW"
    if score >= 80:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    return "LOW"


# -------------------------
# IO
# -------------------------
def latest_csv(folder):
    files = [os.path.join(folder, f) for f in os.listdir(folder) if f.endswith(".csv")]
    if not files:
        raise Exception(f"No CSV in {folder}")
    return max(files, key=os.path.getmtime)


def output_file():
    os.makedirs("output", exist_ok=True)
    return f"output/output_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"


# -------------------------
# RUN
# -------------------------
def run():
    df = pd.read_csv(latest_csv("input"))

    vf = build_vendor_features(df)
    clusters = build_clusters(df)

    disabled_file = get_disabled_file()

    if disabled_file:
        ddf = pd.read_csv(disabled_file)
        mem_v, mem_p = build_memory(ddf)
    else:
        mem_v, mem_p = set(), set()

    results = df.apply(lambda r: score(r, vf, mem_v, mem_p, clusters), axis=1)

    df["score"] = [r[0] for r in results]
    df["risk"] = [classify(r[0], r[1]) for r in results]

    df.to_csv(output_file(), index=False)


if __name__ == "__main__":
    run()