import pandas as pd
import math
import re
import os
from datetime import datetime
from collections import Counter
from rapidfuzz import fuzz


# -------------------------
# COUNTRY RISK (STATIC - 1 YEAR DATA)
# -------------------------
COUNTRY_RISK = {
    "PH": 25, "MA": 25, "EG": 25,
    "VN": 20, "ID": 20, "BD": 20,
    "PK": 15, "NG": 15, "UA": 15,
    "DE": 5, "US": 5, "IN": 5,
}

def get_country_risk(country):
    return COUNTRY_RISK.get(str(country).upper(), 0)


# -------------------------
# ENTROPY
# -------------------------
def calculate_entropy(text):
    if not text:
        return 0
    prob = [float(text.count(c)) / len(text) for c in set(text)]
    return -sum([p * math.log2(p) for p in prob])


# -------------------------
# BASE RULES
# -------------------------
def has_random_pattern(text):
    return bool(re.search(r'[a-zA-Z0-9]{8,}', text))


def numeric_ratio(text):
    digits = sum(c.isdigit() for c in text)
    return digits / len(text) if text else 0


def prefix_mismatch(vendor, package):
    return vendor.lower().replace(" ", "") not in package.lower()


def is_synthetic_vendor(vendor):
    if re.search(r'\d{3,}', vendor):
        return True
    if len(vendor) < 4:
        return True
    return False


# -------------------------
# STRUCTURAL RULES
# -------------------------
def no_vowel_name(vendor):
    return not re.search(r'[aeiouAEIOU]', vendor)


def repeated_chars(vendor):
    return bool(re.search(r'(.)\1\1', vendor))


def too_many_segments(pkg):
    return len(pkg.split('.')) > 5


def repeated_pkg_segment(pkg):
    parts = pkg.split('.')
    return len(parts) != len(set(parts))


def numeric_cluster(pkg):
    return bool(re.search(r'\d{3,}', pkg))


# -------------------------
# VENDOR FEATURES
# -------------------------
def build_vendor_features(df):
    vendor_features = {}

    for vendor, group in df.groupby("vendor_name"):
        packages = group["package_name"].astype(str).tolist()

        prefixes = [".".join(p.split('.')[:3]) for p in packages if '.' in p]
        common_prefix_count = Counter(prefixes).most_common(1)[0][1] if prefixes else 0

        normalized = [re.sub(r'\d+', '', p) for p in packages]
        template_count = Counter(normalized).most_common(1)[0][1] if normalized else 0

        vendor_features[vendor] = {
            "app_count": len(packages),
            "common_prefix_count": common_prefix_count,
            "template_count": template_count
        }

    return vendor_features


# -------------------------
# DISABLED FILE HANDLING
# -------------------------
def get_disabled_file():
    folder = "disabled"

    if not os.path.exists(folder):
        return None

    files = [f for f in os.listdir(folder) if f.endswith(".csv")]

    if not files:
        return None

    files.sort(reverse=True)
    return os.path.join(folder, files[0])


def build_disabled_memory(df):
    vendors = set(df["vendor_name"].astype(str).str.lower())

    packages = set()
    for pkg in df["package_name"].astype(str):
        base = ".".join(pkg.split('.')[:3])
        packages.add(base.lower())

    return vendors, packages


def similar_vendor(vendor, memory_vendors):
    vendor = vendor.lower()
    for v in memory_vendors:
        if fuzz.ratio(vendor, v) > 85:
            return True
    return False


def package_family_match(pkg, memory_packages):
    base = ".".join(pkg.split('.')[:3]).lower()
    for p in memory_packages:
        if fuzz.ratio(base, p) > 90:
            return True
    return False


# -------------------------
# SUBMISSION CLUSTERS
# -------------------------
def build_submission_clusters(df):
    clusters = {}

    for date, group in df.groupby("submission_date"):
        bases = [".".join(str(p).split('.')[:3]) for p in group["package_name"]]
        count = Counter(bases)
        clusters[date] = max(count.values()) if count else 0

    return clusters


# -------------------------
# SCORING
# -------------------------
def structural_score(row, vendor_features, mem_vendors, mem_pkgs, clusters):
    score = 0
    reasons = []

    name = str(row.get("app_name", ""))
    pkg = str(row.get("package_name", ""))
    vendor = str(row.get("vendor_name", ""))
    country = str(row.get("country", "")).upper()
    tier = str(row.get("vendor_tier", "")).upper()
    date = row.get("submission_date")

    combined = name + pkg

    if calculate_entropy(combined) > 4:
        score += 25; reasons.append("high_entropy")

    if has_random_pattern(pkg):
        score += 20; reasons.append("random_string")

    if numeric_ratio(pkg) > 0.3:
        score += 15; reasons.append("numeric_heavy")

    if prefix_mismatch(vendor, pkg):
        score += 20; reasons.append("prefix_mismatch")

    if is_synthetic_vendor(vendor):
        score += 20; reasons.append("synthetic_vendor")

    if no_vowel_name(vendor):
        score += 10; reasons.append("no_vowel_vendor")

    if repeated_chars(vendor):
        score += 10; reasons.append("repeated_chars_vendor")

    if too_many_segments(pkg):
        score += 25; reasons.append("too_many_segments")

    if repeated_pkg_segment(pkg):
        score += 30; reasons.append("repeated_pkg_segment")

    if numeric_cluster(pkg):
        score += 20; reasons.append("numeric_cluster")

    if repeated_pkg_segment(pkg) and numeric_cluster(pkg):
        score += 15; reasons.append("combo_pkg")

    vf = vendor_features.get(vendor, {})
    if vf.get("app_count", 0) >= 5:
        score += 15; reasons.append("vendor_many_apps")

    if vf.get("common_prefix_count", 0) >= 3:
        score += 20; reasons.append("vendor_prefix_reuse")

    if vf.get("template_count", 0) >= 3:
        score += 25; reasons.append("vendor_template_reuse")

    if similar_vendor(vendor, mem_vendors):
        score += 25; reasons.append("vendor_similarity")

    if package_family_match(pkg, mem_pkgs):
        score += 30; reasons.append("package_family")

    score += get_country_risk(country)

    size = clusters.get(date, 0)
    if size >= 10:
        score += 30; reasons.append("cluster_high")
    elif size >= 5:
        score += 20; reasons.append("cluster_mid")

    return score, reasons, tier


# -------------------------
# CLASSIFY
# -------------------------
def classify(score, tier):
    if tier in ["GOLD", "PLATINUM"]:
        return "LOW"

    if score >= 80:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    return "LOW"


# -------------------------
# INPUT / OUTPUT
# -------------------------
def get_input_file():
    files = [f for f in os.listdir("input") if f.endswith(".csv")]
    if not files:
        raise Exception("No input file")
    files.sort(reverse=True)
    return os.path.join("input", files[0])


def get_output_file():
    os.makedirs("output", exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"output/output_{ts}.csv"


# -------------------------
# RUN
# -------------------------
def run():
    input_file = get_input_file()
    output_file = get_output_file()
    disabled_file = get_disabled_file()

    df = pd.read_csv(input_file)

    if disabled_file:
        ddf = pd.read_csv(disabled_file)
        mem_vendors, mem_pkgs = build_disabled_memory(ddf)
    else:
        mem_vendors, mem_pkgs = set(), set()

    vf = build_vendor_features(df)
    clusters = build_submission_clusters(df)

    results = df.apply(lambda r: structural_score(r, vf, mem_vendors, mem_pkgs, clusters), axis=1)

    df["score"] = [r[0] for r in results]
    df["reasons"] = [",".join(r[1]) for r in results]
    df["risk"] = [classify(r[0], r[2]) for r in results]

    df.to_csv(output_file, index=False)


# -------------------------
# EXECUTE
# -------------------------
if __name__ == "__main__":
    run()