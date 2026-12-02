import pandas as pd
import re
import os
import math
from datetime import datetime
from collections import Counter
from rapidfuzz import fuzz


def safe(x):
    return str(x) if pd.notna(x) else ""


# ---------------- COUNTRY RISK ----------------

HIGH_RISK_COUNTRIES = {
    "ALBANIA", "CANADA", "FRANCE", "GERMANY", "INDONESIA",
    "IRELAND", "MOROCCO", "PHILIPPINES", "SOUTH AFRICA",
    "SPAIN", "UNITED KINGDOM", "UNITED STATES"
}

MEDIUM_RISK_COUNTRIES = {
    "AUSTRIA", "BELGIUM", "CHINA", "DENMARK", "FINLAND",
    "HONG KONG", "INDIA", "NETHERLANDS", "PAKISTAN",
    "SINGAPORE", "SWEDEN"
}


def get_country_risk(country):
    country = safe(country).strip().upper()
    if country in HIGH_RISK_COUNTRIES:
        return 15
    if country in MEDIUM_RISK_COUNTRIES:
        return 7
    return 0


# ---------------- WHITELIST ----------------
# NEW: Known legitimate package prefixes — skip scoring entirely if matched.
# Add more prefixes as you discover legitimate recurring vendors.

KNOWN_LEGIT_PREFIXES = {
    "com.google",
    "com.facebook",
    "com.microsoft",
    "com.adobe",
    "com.netflix",
    "com.spotify",
    "com.amazon",
    "com.apple",
    "com.twitter",
    "com.instagram",
    "com.whatsapp",
    "com.linkedin",
    "com.snapchat",
    "com.uber",
    "com.airbnb",
    "com.paypal",
    "com.samsung",
    "com.sony",
    "com.lg.android",
    "com.huawei",
    "com.xiaomi",
    "com.opera",
    "com.mozilla",
    "tv.twitch",
    "com.discord",
    "com.dropbox",
    "com.evernote",
    "com.slack",
    "com.zoom",
}


def is_whitelisted(pkg):
    """
    Returns True if the package starts with any known-legit prefix.
    This short-circuits the entire scoring pipeline → zero false positives
    for established publishers.
    """
    pkg = safe(pkg).lower().strip()
    return any(pkg.startswith(prefix) for prefix in KNOWN_LEGIT_PREFIXES)


# ---------------- ENTROPY ----------------
# NEW: Shannon entropy measures randomness in the package name.
# Real packages: ~3.0–4.0  |  Auto-generated/random packages: 4.5+
# Replaces/supplements the simpler numeric_ratio check.

def package_entropy(pkg):
    """
    Calculates Shannon entropy of the full package name string
    (dots included — they're part of the pattern).
    """
    pkg = safe(pkg)
    if not pkg:
        return 0.0
    freq = Counter(pkg)
    total = len(pkg)
    return -sum(
        (count / total) * math.log2(count / total)
        for count in freq.values()
    )


def entropy_score(pkg):
    """
    Converts raw entropy into a risk score contribution.
    Thresholds tuned to minimize false positives on real-world packages.

    Entropy < 3.0  → very simple/repetitive name → low suspicion (+0)
    Entropy 3.0–4.2 → normal range → no penalty (+0)
    Entropy 4.2–4.6 → slightly random-looking → mild penalty (+10)
    Entropy > 4.6  → strongly random → high penalty (+25)
    """
    e = package_entropy(pkg)
    if e > 4.6:
        return 25, f"high_entropy:{e:.2f}:+25"
    elif e > 4.2:
        return 10, f"elevated_entropy:{e:.2f}:+10"
    return 0, None


# ---------------- STRUCTURAL ----------------

def numeric_ratio(pkg):
    pkg = safe(pkg)
    digits = sum(c.isdigit() for c in pkg)
    return digits / len(pkg) if pkg else 0


def has_numeric_cluster(pkg):
    return bool(re.search(r"\d{3,}", safe(pkg)))


def too_many_segments(pkg):
    return len(safe(pkg).split(".")) > 5


def repeated_pkg(pkg):
    parts = safe(pkg).split(".")
    return len(parts) != len(set(parts))


# ---------------- NAME MATCH ----------------

def has_name_match(vendor, app, pkg):
    vendor_tokens = [t for t in safe(vendor).lower().split() if len(t) > 3]
    app_tokens = [t for t in safe(app).lower().split() if len(t) > 3]
    pkg_parts = safe(pkg).lower().split(".")
    for part in pkg_parts:
        for t in vendor_tokens + app_tokens:
            if t in part:
                return True
    return False


# ---------------- PLATFORM ----------------

def is_platform_app(pkg):
    pkg = safe(pkg).lower()
    return pkg.startswith("com.amazon.rialto.webapp")


def is_amzn_generated_package(pkg):
    pkg = safe(pkg).lower().strip()
    return (
        pkg.startswith("amzn1.devportal.mobileapp.")
        or pkg.startswith("amzn1.application.")
    )


# ---------------- BRAND TOKEN ----------------

def has_strong_brand_token(pkg):
    parts = safe(pkg).lower().split(".")
    for p in parts:
        if 3 <= len(p) <= 8 and p.isalpha():
            return True
    return False


# ---------------- VENDOR LINGUISTICS ----------------

RARE_CHARS = set("qxzjv")


def vowel_ratio(name):
    name = safe(name).lower()
    vowels = sum(c in "aeiou" for c in name)
    letters = sum(c.isalpha() for c in name)
    return vowels / letters if letters else 0


def has_weird_clusters(name):
    return bool(re.search(r"[bcdfghjklmnpqrstvwxyz]{5,}", safe(name).lower()))


def rare_char_ratio(name):
    name = safe(name).lower()
    rare = sum(c in RARE_CHARS for c in name)
    letters = sum(c.isalpha() for c in name)
    return rare / letters if letters else 0


# ---------------- TOKEN REUSE ----------------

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


# ---------------- VENDOR FEATURES ----------------

def build_vendor_features(df):
    features = {}
    for vendor, group in df.groupby("vendor_name", sort=False):
        pkgs = group["android_package_name"].astype(str).tolist()
        prefixes = [".".join(p.split(".")[:3]) for p in pkgs]
        prefix_count = Counter(prefixes).most_common(1)[0][1] if prefixes else 0
        normalized = [re.sub(r"\d+", "", p) for p in pkgs]
        template_count = Counter(normalized).most_common(1)[0][1] if normalized else 0
        features[vendor] = {"prefix": prefix_count, "template": template_count}
    return features


# ---------------- DISABLED MEMORY ----------------

def get_disabled_file():
    if not os.path.exists("disabled"):
        return None
    files = [f for f in os.listdir("disabled") if f.endswith(".csv")]
    if not files:
        return None
    return os.path.join("disabled", sorted(files)[-1])


def build_memory(df):
    vendors = set(df["vendor_name"].astype(str).str.lower())
    pkgs = set(
        ".".join(p.split(".")[:3]).lower()
        for p in df["android_package_name"].astype(str)
    )
    return vendors, pkgs


def vendor_sim(v, mem):
    v = safe(v).lower()
    return any(fuzz.ratio(v, x) > 85 for x in mem)


def pkg_sim(p, mem):
    base = ".".join(safe(p).split(".")[:3]).lower()
    return any(fuzz.ratio(base, x) > 90 for x in mem)


# ---------------- SCORING ----------------

def score(row, vf, mem_v, mem_p, token_freq):

    pkg = safe(row["android_package_name"])
    vendor = safe(row["vendor_name"])
    app = safe(row["asin_display_name"])
    country = safe(row["vendor_country"]).upper()
    tier_raw = safe(row["vendor_trust_tier"]).lower()

    # Trusted vendors always exit early
    if "gold" in tier_raw or "platinum" in tier_raw:
        return 0, "TRUSTED", ["trusted_vendor"]

    # NEW: Whitelisted package → exit early, zero score
    # This prevents false positives on well-known publishers
    if is_whitelisted(pkg):
        return 0, "WHITELISTED", ["whitelisted_prefix"]

    s = 0
    suspicious_flags = 0
    reasons = []

    platform_app = is_platform_app(pkg)
    amzn_generated = is_amzn_generated_package(pkg)

    # ---------------- STRUCTURAL ----------------

    if not platform_app:

        if numeric_ratio(pkg) > 0.4:
            s += 10
            reasons.append("numeric_ratio:+10")

        if not amzn_generated and has_numeric_cluster(pkg):
            s += 20
            suspicious_flags += 1
            reasons.append("numeric_cluster:+20")

        if too_many_segments(pkg):
            s += 20
            suspicious_flags += 1
            reasons.append("too_many_segments:+20")

        if repeated_pkg(pkg):
            s += 25
            suspicious_flags += 1
            reasons.append("repeated_package:+25")

        # NEW: Entropy check replaces/supplements numeric_ratio
        # Only applied to non-platform apps to avoid noise
        if not amzn_generated:
            e_score, e_reason = entropy_score(pkg)
            if e_score > 0:
                s += e_score
                if e_score >= 25:
                    suspicious_flags += 1
                reasons.append(e_reason)

    # ---------------- MATCH ----------------

    name_match = has_name_match(vendor, app, pkg)

    if not name_match and not amzn_generated:
        if not has_strong_brand_token(pkg) and not platform_app:
            s += 20
            suspicious_flags += 1
            reasons.append("name_mismatch:+20")
        elif platform_app:
            s += 5
            reasons.append("platform_name_mismatch:+5")

    # ---------------- VENDOR ----------------

    vr = vowel_ratio(vendor)
    if vr < 0.25 or vr > 0.7:
        s += 20
        suspicious_flags += 1
        reasons.append("vowel_ratio:+20")

    if has_weird_clusters(vendor):
        s += 25
        suspicious_flags += 1
        reasons.append("weird_clusters:+25")

    if rare_char_ratio(vendor) > 0.25:
        s += 20
        suspicious_flags += 1
        reasons.append("rare_char_ratio:+20")

    if has_reused_token(vendor, token_freq):
        s += 40
        suspicious_flags += 1
        reasons.append("reused_vendor_token:+40")

    if vendor_sim(vendor, mem_v):
        s += 40
        suspicious_flags += 1
        reasons.append("vendor_similarity:+40")

    if pkg_sim(pkg, mem_p):
        s += 50
        suspicious_flags += 1
        reasons.append("package_similarity:+50")

    # ---------------- CONDITIONAL ----------------

    if suspicious_flags >= 1:

        v = vf.get(vendor, {})

        if not platform_app:
            if v.get("prefix", 0) >= 2:
                s += 15
                reasons.append("prefix_reuse:+15")
            if v.get("template", 0) >= 2:
                s += 20
                reasons.append("template_reuse:+20")

        country_score = get_country_risk(country)
        if country_score > 0:
            s += country_score
            reasons.append(f"country_risk:+{country_score}")

    s = min(s, 100)
    return s, "NORMAL", reasons


# ---------------- CLASSIFICATION ----------------

def classify(score, tier_flag):
    if tier_flag in ("TRUSTED", "WHITELISTED"):  # NEW: whitelisted → always LOW
        return "LOW"
    if score >= 80:
        return "HIGH"
    elif score >= 40:
        return "MEDIUM"
    return "LOW"


# ---------------- FILE LOADING ----------------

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


# ---------------- OUTPUT ----------------

def output_file():
    os.makedirs("output", exist_ok=True)
    return f"output/output_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"


# ---------------- MAIN ----------------

def run():

    input_file = latest_file("input")
    df = load_input_file(input_file)

    TEXT_COLUMNS = [
        "vendor_name", "android_package_name",
        "asin_display_name", "vendor_country", "vendor_trust_tier"
    ]

    for col in TEXT_COLUMNS:
        if col not in df.columns:
            df[col] = ""
        df[col] = df[col].fillna("").astype(str)

    vf = build_vendor_features(df)
    token_freq = build_token_freq(df)

    disabled_file = get_disabled_file()
    if disabled_file:
        ddf = pd.read_csv(disabled_file)
        for col in TEXT_COLUMNS:
            if col not in ddf.columns:
                ddf[col] = ""
            ddf[col] = ddf[col].fillna("").astype(str)
        mem_v, mem_p = build_memory(ddf)
    else:
        mem_v, mem_p = set(), set()

    results = df.apply(
        lambda r: score(r, vf, mem_v, mem_p, token_freq),
        axis=1
    )

    df["score"] = [r[0] for r in results]
    df["risk"] = [classify(r[0], r[1]) for r in results]
    df["reasons"] = [" | ".join(r[2]) for r in results]

    out = output_file()
    df.to_csv(out, index=False)
    print(f"Saved: {out}")

    # NEW: Print a quick summary so you can spot-check whitelist/entropy impact
    total = len(df)
    whitelisted = (df["reasons"] == "whitelisted_prefix").sum()
    high = (df["risk"] == "HIGH").sum()
    medium = (df["risk"] == "MEDIUM").sum()
    low = (df["risk"] == "LOW").sum()
    entropy_flagged = df["reasons"].str.contains("entropy").sum()

    print(f"\n--- Summary ---")
    print(f"Total rows      : {total}")
    print(f"Whitelisted     : {whitelisted}  (auto LOW, skipped scoring)")
    print(f"Entropy flagged : {entropy_flagged}")
    print(f"HIGH risk       : {high}")
    print(f"MEDIUM risk     : {medium}")
    print(f"LOW risk        : {low}")


if __name__ == "__main__":
    run()
