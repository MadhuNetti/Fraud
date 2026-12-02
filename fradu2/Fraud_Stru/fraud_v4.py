import pandas as pd
import re
import os
from datetime import datetime
from collections import Counter
from rapidfuzz import fuzz



def safe(x):
    return str(x) if pd.notna(x) else ""

HIGH_RISK_COUNTRIES = {
    "ALBANIA",
    "CANADA",
    "FRANCE",
    "GERMANY",
    "INDONESIA",
    "IRELAND",
    "MOROCCO",
    "PHILIPPINES",
    "SOUTH AFRICA",
    "SPAIN",
    "UNITED KINGDOM",
    "UNITED STATES"
}

MEDIUM_RISK_COUNTRIES = {
    "AUSTRIA",
    "BELGIUM",
    "CHINA",
    "DENMARK",
    "FINLAND",
    "HONG KONG",
    "INDIA",
    "NETHERLANDS",
    "PAKISTAN",
    "SINGAPORE",
    "SWEDEN"
}


def get_country_risk(country):
    country = safe(country).strip().upper()

    if country in HIGH_RISK_COUNTRIES:
        return 15

    if country in MEDIUM_RISK_COUNTRIES:
        return 7

    return 0


def numeric_ratio(pkg):
    pkg = safe(pkg)
    digits = sum(c.isdigit() for c in pkg)
    return digits / len(pkg) if pkg else 0


def has_numeric_cluster(pkg):
    return bool(re.search(r'\d{3,}', safe(pkg)))


def too_many_segments(pkg):
    return len(safe(pkg).split(".")) > 5


def repeated_pkg(pkg):
    parts = safe(pkg).split(".")
    return len(parts) != len(set(parts))


def has_name_match(vendor, app, pkg):
    vendor_tokens = [t for t in safe(vendor).lower().split() if len(t) > 3]
    app_tokens = [t for t in safe(app).lower().split() if len(t) > 3]
    pkg_parts = safe(pkg).lower().split(".")

    for part in pkg_parts:
        for t in vendor_tokens + app_tokens:
            if t in part:
                return True
    return False


# ---------------- NEW: PLATFORM DETECTION ----------------
def is_platform_app(pkg):
    pkg = safe(pkg).lower()
    return pkg.startswith("com.amazon.rialto.webapp")


# ---------------- NEW: BRAND TOKEN DETECTION ----------------
def has_strong_brand_token(pkg):
    parts = safe(pkg).lower().split(".")
    for p in parts:
        if 3 <= len(p) <= 8 and p.isalpha():
            return True
    return False


RARE_CHARS = set("qxzjv")


def vowel_ratio(name):
    name = safe(name).lower()
    vowels = sum(c in "aeiou" for c in name)
    letters = sum(c.isalpha() for c in name)
    return vowels / letters if letters else 0


def has_weird_clusters(name):
    return bool(re.search(r'[bcdfghjklmnpqrstvwxyz]{5,}', safe(name).lower()))


def rare_char_ratio(name):
    name = safe(name).lower()
    rare = sum(c in RARE_CHARS for c in name)
    letters = sum(c.isalpha() for c in name)
    return rare / letters if letters else 0


def build_token_freq(df):
    counter = Counter()
    for v in df["vendor_name"]:
        for word in safe(v).lower().split():
            if len(word) > 4:
                counter[word] += 1
    return counter


def has_reused_token(name, token_freq):
    for word in safe(name).lower().split():
        if token_freq.get(word, 0) >= 3:
            return True
    return False


def build_vendor_features(df):
    features = {}
    for vendor, group in df.groupby("vendor_name"):
        pkgs = group["android_package_name"].astype(str).tolist()

        prefixes = [".".join(p.split('.')[:3]) for p in pkgs]
        prefix_count = Counter(prefixes).most_common(1)[0][1] if prefixes else 0

        normalized = [re.sub(r'\d+', '', p) for p in pkgs]
        template_count = Counter(normalized).most_common(1)[0][1] if normalized else 0

        features[vendor] = {
            "prefix": prefix_count,
            "template": template_count
        }

    return features


def get_disabled_file():
    if not os.path.exists("disabled"):
        return None
    files = [f for f in os.listdir("disabled") if f.endswith(".csv")]
    if not files:
        return None
    return os.path.join("disabled", sorted(files)[-1])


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


def build_clusters(df):
    df["last_submission_date_utc"] = pd.to_datetime(df["last_submission_date_utc"], errors='coerce')

    clusters = {}
    for d, group in df.groupby("last_submission_date_utc"):
        bases = [".".join(str(p).split('.')[:3]) for p in group["android_package_name"]]
        clusters[d] = max(Counter(bases).values()) if bases else 0

    return clusters


def score(row, vf, mem_v, mem_p, clusters, token_freq):
    pkg = safe(row["android_package_name"])
    vendor = safe(row["vendor_name"])
    app = safe(row["asin_display_name"])
    country = safe(row["vendor_country"]).upper()
    tier_raw = safe(row["vendor_trust_tier"]).lower()
    date = pd.to_datetime(row["last_submission_date_utc"], errors='coerce')

    if "gold" in tier_raw or "platinum" in tier_raw:
        return 0, "TRUSTED"

    s = 0
    suspicious_flags = 0
    reasons = []

    platform_app = is_platform_app(pkg)

    # ---------------- STRUCTURAL ----------------
    if not platform_app:
        if numeric_ratio(pkg) > 0.4:
            s += 10

        if has_numeric_cluster(pkg):
            s += 20
            suspicious_flags += 1

        if too_many_segments(pkg):
            s += 20
            suspicious_flags += 1

        if repeated_pkg(pkg):
            s += 25
            suspicious_flags += 1

    # ---------------- MATCH FIX ----------------
    name_match = has_name_match(vendor, app, pkg)

    if not name_match:
        if not has_strong_brand_token(pkg) and not platform_app:
            s += 20
            suspicious_flags += 1
        elif platform_app:
            s += 5  # reduced penalty

    # ---------------- VENDOR ----------------
    vr = vowel_ratio(vendor)
    if vr < 0.25 or vr > 0.7:
        s += 20
        suspicious_flags += 1

    if has_weird_clusters(vendor):
        s += 25
        suspicious_flags += 1

    if rare_char_ratio(vendor) > 0.25:
        s += 20
        suspicious_flags += 1

    if has_reused_token(vendor, token_freq):
        s += 40
        suspicious_flags += 1

    if vendor_sim(vendor, mem_v):
        s += 40
        suspicious_flags += 1

    if pkg_sim(pkg, mem_p):
        s += 50
        suspicious_flags += 1

    # ---------------- CONDITIONAL ----------------
    if suspicious_flags >= 1:
        v = vf.get(vendor, {})

        if not platform_app:
            if v.get("prefix", 0) >= 2:
                s += 15

            if v.get("template", 0) >= 2:
                s += 20

        country_score = get_country_risk(country)
        if country_score > 0:
            s += country_score

        c = clusters.get(date, 0)
        if c >= 5:
            s += 25
        elif c >= 3:
            s += 15

    s = min(s, 100)

    return s, "NORMAL", reasons


def classify(score, tier_flag):
    if tier_flag == "TRUSTED":
        return "LOW"
    if score >= 80:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    return "LOW"


def latest_file(folder):
    files = [
        os.path.join(folder, f)
        for f in os.listdir(folder)
        if f.endswith((".csv", ".xlsx"))
    ]

    if not files:
        raise Exception(f"No CSV/XLSX in {folder}")

    files.sort(key=lambda x: os.path.getmtime(x))
    return files[-1]

def load_input_file(path):
    if path.endswith(".csv"):
        return pd.read_csv(path)

    elif path.endswith(".xlsx"):
        return pd.read_excel(path)

    else:
        raise Exception("Unsupported file format")

def output_file():
    os.makedirs("output", exist_ok=True)
    return f"output/output_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"


def run():
    input_file = latest_file("input")
    df = load_input_file(input_file)
    df["last_submission_date_utc"] = pd.to_datetime(
    df["last_submission_date_utc"],
    errors="coerce"
)

    vf = build_vendor_features(df)
    clusters = build_clusters(df)
    token_freq = build_token_freq(df)

    disabled_file = get_disabled_file()

    if disabled_file:
        ddf = pd.read_csv(disabled_file)
        mem_v, mem_p = build_memory(ddf)
    else:
        mem_v, mem_p = set(), set()

    results = df.apply(lambda r: score(r, vf, mem_v, mem_p, clusters, token_freq), axis=1)

    df["score"] = [r[0] for r in results]
    df["risk"] = [classify(r[0], r[1]) for r in results]

    df.to_csv(output_file(), index=False)


if __name__ == "__main__":
    run()