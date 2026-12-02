import os
import re
import math
from datetime import datetime
from collections import Counter, defaultdict

import pandas as pd
from rapidfuzz import fuzz


# ============================================================
# CONFIGURATION
# ============================================================

HIGH_RISK_THRESHOLD = 80
MEDIUM_RISK_THRESHOLD = 40

MIN_VENDOR_HISTORY = 2

VENDOR_SIMILARITY = 85
PACKAGE_SIMILARITY = 90
BINARY_SIMILARITY = 90
DESCRIPTION_SIMILARITY = 92

MAX_ENGINE_SCORE = {
    "app_integrity": 30,
    "historical": 40,
    "cross_vendor": 40,
    "structural": 30,
    "vendor_stability": 20,
    "submission": 20,
    "publisher": 10,
    "description": 10
}


# ============================================================
# REQUIRED INPUT COLUMNS
# ============================================================

REQUIRED_COLUMNS = [

    "vendor_name",
    "contact_name",

    "vendor_trust_tier",
    "vendor_creation_date_utc",

    "asin_display_name",
    "android_package_name",
    "original_file_name",

    "vendor_long_desc1",
    "vendor_short_desc",

    "lmu_submission_date_utc",
    "last_submission_date_utc",

    "category_name"

]


# ============================================================
# COMMON STOP WORDS
# ============================================================

PACKAGE_STOPWORDS = {
    "com",
    "org",
    "net",
    "co",
    "io",
    "app",
    "apps",
    "android",
    "mobile",
    "free",
    "lite",
    "pro"
}

VENDOR_STOPWORDS = {
    "studio",
    "studios",
    "software",
    "solution",
    "solutions",
    "technology",
    "technologies",
    "company",
    "limited",
    "ltd",
    "inc"
}


# ============================================================
# GENERIC HELPERS
# ============================================================

def safe(value):
    if pd.isna(value):
        return ""
    return str(value).strip()


def normalize(text):

    text = safe(text).lower()

    text = text.replace(".apk", "")

    text = re.sub(r"[._/\\-]", " ", text)

    text = re.sub(r"[^a-z0-9 ]", " ", text)

    text = re.sub(r"\s+", " ", text)

    return text.strip()


def remove_numbers(text):

    return re.sub(r"\d+", "", text)


def tokenize(text, stopwords=None):

    stopwords = stopwords or set()

    words = []

    for token in normalize(text).split():

        token = remove_numbers(token)

        if len(token) < 3:
            continue

        if token in stopwords:
            continue

        words.append(token)

    return words


def vendor_tokens(text):

    return tokenize(text, VENDOR_STOPWORDS)


def package_tokens(text):

    return tokenize(text, PACKAGE_STOPWORDS)


def app_tokens(text):

    return tokenize(text)


def binary_tokens(text):

    return tokenize(text)


def description_tokens(text):

    return tokenize(text)


# ============================================================
# STRING UTILITIES
# ============================================================

def similarity(a, b):

    return fuzz.ratio(
        normalize(a),
        normalize(b)
    )


def namespace(package):

    package = safe(package).lower()

    parts = package.split(".")

    if len(parts) >= 3:
        return ".".join(parts[:3])

    return package


def package_depth(package):

    return len([
        x
        for x in safe(package).split(".")
        if x
    ])


def repeated_segments(package):

    segments = [
        x.lower()
        for x in safe(package).split(".")
        if x
    ]

    return len(segments) != len(set(segments))


def numeric_ratio(text):

    text = safe(text)

    if not text:
        return 0

    digits = sum(
        c.isdigit()
        for c in text
    )

    return digits / len(text)


def has_numeric_cluster(text):

    return bool(
        re.search(r"\d{3,}", safe(text))
    )


def package_entropy(package):

    package = safe(package)

    if not package:
        return 0

    counts = Counter(package)

    total = len(package)

    entropy = 0

    for count in counts.values():

        probability = count / total

        entropy -= (
            probability *
            math.log2(probability)
        )

    return entropy


# ============================================================
# FILE HELPERS
# ============================================================

def latest_file(folder):

    files = [

        os.path.join(folder, file)

        for file in os.listdir(folder)

        if file.endswith(
            (".csv", ".xlsx")
        )

    ]

    if not files:

        raise Exception(
            f"No input files found in {folder}"
        )

    files.sort(
        key=os.path.getmtime
    )

    return files[-1]


def load_dataframe(path):

    if path.endswith(".csv"):
        return pd.read_csv(path)

    if path.endswith(".xlsx"):
        return pd.read_excel(path)

    raise Exception(
        "Unsupported file format"
    )


def output_file():

    os.makedirs(
        "output",
        exist_ok=True
    )

    return os.path.join(

        "output",

        f"output_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

    )
# ============================================================
# DATA PREPARATION
# ============================================================

def prepare_dataframe(df):

    df = df.copy()

    for col in REQUIRED_COLUMNS:

        if col not in df.columns:
            df[col] = ""

        df[col] = (
            df[col]
            .fillna("")
            .astype(str)
            .str.strip()
        )

    return df


# ============================================================
# DISABLED DATASET
# ============================================================

def latest_disabled_file():

    if not os.path.exists("disabled"):
        return None

    files = [
        os.path.join("disabled", f)
        for f in os.listdir("disabled")
        if f.endswith(".csv")
    ]

    if not files:
        return None

    files.sort(key=os.path.getmtime)

    return files[-1]


def load_disabled_dataframe():

    file = latest_disabled_file()

    if file is None:
        return None

    return prepare_dataframe(
        pd.read_csv(file)
    )


# ============================================================
# BUILD CONTEXT
# ============================================================

def build_context(df, disabled_df):

    context = {}

    # ----------------------------------------
    # Vendor Groups
    # ----------------------------------------

    context["vendor_groups"] = {
        vendor: group.reset_index(drop=True)
        for vendor, group in df.groupby(
            "vendor_name",
            sort=False
        )
    }

    # ----------------------------------------
    # Vendor Namespace Statistics
    # ----------------------------------------

    vendor_namespace_stats = {}

    for vendor, group in context["vendor_groups"].items():

        counts = Counter(
            namespace(pkg)
            for pkg in group["android_package_name"]
        )

        vendor_namespace_stats[vendor] = {
            "total": len(group),
            "counts": counts
        }

    context["vendor_namespace_stats"] = vendor_namespace_stats
    # ----------------------------------------
    # Historical Memory
    # ----------------------------------------

    history = {

        "vendors": [],
        "packages": [],
        "binaries": [],
        "descriptions": []

    }

    if disabled_df is not None:

        for _, row in disabled_df.iterrows():

            history["vendors"].append(
                normalize(
                    row["vendor_name"]
                )
            )

            history["packages"].append(
                namespace(
                    row["android_package_name"]
                )
            )

            history["binaries"].append(
                normalize(
                    row["original_file_name"]
                )
            )

            history["descriptions"].append(
                normalize(
                    row["vendor_long_desc1"]
                    + " "
                    + row["vendor_short_desc"]
                )
            )

    context["history"] = history

    # ----------------------------------------
    # Cross Vendor Memory
    # ----------------------------------------

    cross = {

        "package": defaultdict(set),
        "binary": defaultdict(set),
        "description": defaultdict(set)

    }

    for _, row in df.iterrows():

        vendor = safe(
            row["vendor_name"]
        )

        pkg = namespace(
            row["android_package_name"]
        )

        binary = normalize(
            row["original_file_name"]
        )

        desc = normalize(
            row["vendor_long_desc1"]
            + " "
            + row["vendor_short_desc"]
        )

        if pkg:
            cross["package"][pkg].add(vendor)

        if binary:
            cross["binary"][binary].add(vendor)

        if desc:
            cross["description"][desc].add(vendor)

    context["cross_vendor"] = cross

    return context
# ============================================================
# ENGINE 1 : APP INTEGRITY ENGINE
# ============================================================

def token_overlap(left, right):

    left = set(left)
    right = set(right)

    if not left or not right:
        return 0.0

    return len(left & right) / len(left | right)


def app_integrity_engine(row, context):

    score = 0
    reasons = []

    app = app_tokens(
        row["asin_display_name"]
    )

    package = package_tokens(
        row["android_package_name"]
    )

    binary = binary_tokens(
        row["original_file_name"]
    )

    # -----------------------------------------
    # Pairwise Similarities
    # -----------------------------------------

    similarities = []

    if app and package:

        ap = token_overlap(
            app,
            package
        )

        similarities.append(ap)

        if ap < 0.30:
            reasons.append(
                "app_package_mismatch"
            )

    if app and binary:

        ab = token_overlap(
            app,
            binary
        )

        similarities.append(ab)

        if ab < 0.30:
            reasons.append(
                "app_binary_mismatch"
            )

    if package and binary:

        pb = token_overlap(
            package,
            binary
        )

        similarities.append(pb)

        if pb < 0.30:
            reasons.append(
                "package_binary_mismatch"
            )

    if not similarities:

        return {

            "engine": "app_integrity",

            "score": 0,

            "reasons": []

        }

    integrity = (
        sum(similarities) /
        len(similarities)
    )

    # -----------------------------------------
    # Score
    # -----------------------------------------

    if integrity >= 0.85:

        score = -10

        reasons.insert(
            0,
            "app_integrity_strong"
        )

    elif integrity >= 0.60:

        score = -5

        reasons.insert(
            0,
            "app_integrity_good"
        )

    elif integrity >= 0.35:

        score = 10

        reasons.insert(
            0,
            "app_integrity_partial"
        )

    else:

        score = 30

        reasons.insert(
            0,
            "app_integrity_poor"
        )

    score = max(
        -10,
        min(
            score,
            MAX_ENGINE_SCORE["app_integrity"]
        )
    )

    return {

        "engine": "app_integrity",

        "score": score,

        "reasons": reasons

    }
# ============================================================
# ENGINE 2 : HISTORICAL SIMILARITY ENGINE
# ============================================================

def best_similarity(value, candidates):

    value = normalize(value)

    if not value:
        return 0

    best = 0

    for candidate in candidates:

        score = fuzz.ratio(value, candidate)

        if score > best:
            best = score

        if best == 100:
            break

    return best


def historical_similarity_engine(row, context):

    score = 0
    reasons = []

    history = context["history"]

    vendor = safe(
        row["vendor_name"]
    )

    package = namespace(
        row["android_package_name"]
    )

    binary = safe(
        row["original_file_name"]
    )

    description = normalize(

        row["vendor_long_desc1"]
        + " "
        + row["vendor_short_desc"]

    )

    # --------------------------------------------------
    # Vendor Similarity
    # --------------------------------------------------

    vendor_similarity = best_similarity(

        vendor,

        history["vendors"]

    )

    if vendor_similarity >= 95:

        score += 40

        reasons.append(
            "historical_vendor_exact"
        )

    elif vendor_similarity >= VENDOR_SIMILARITY:

        score += 25

        reasons.append(
            "historical_vendor_similar"
        )

    # --------------------------------------------------
    # Package Similarity
    # --------------------------------------------------

    package_similarity = best_similarity(

        package,

        history["packages"]

    )

    if package_similarity >= 98:

        score += 40

        reasons.append(
            "historical_package_exact"
        )

    elif package_similarity >= PACKAGE_SIMILARITY:

        score += 30

        reasons.append(
            "historical_package_similar"
        )

    # --------------------------------------------------
    # Binary Similarity
    # --------------------------------------------------

    binary_similarity = best_similarity(

        binary,

        history["binaries"]

    )

    if binary_similarity >= 98:

        score += 30

        reasons.append(
            "historical_binary_exact"
        )

    elif binary_similarity >= BINARY_SIMILARITY:

        score += 20

        reasons.append(
            "historical_binary_similar"
        )

    # --------------------------------------------------
    # Description Similarity
    # --------------------------------------------------

    if description:

        description_similarity = best_similarity(

            description,

            history["descriptions"]

        )

        if description_similarity >= 98:

            score += 30

            reasons.append(
                "historical_description_exact"
            )

        elif description_similarity >= DESCRIPTION_SIMILARITY:

            score += 20

            reasons.append(
                "historical_description_similar"
            )

    score = min(

        score,

        MAX_ENGINE_SCORE["historical"]

    )

    return {

        "engine": "historical",

        "score": score,

        "reasons": reasons

    }
# ============================================================
# ENGINE 3 : STRUCTURAL ENGINE
# ============================================================

def vowel_ratio(text):

    text = re.sub(r"[^a-z]", "", normalize(text))

    if not text:
        return 0.0

    vowels = sum(ch in "aeiou" for ch in text)

    return vowels / len(text)


def longest_consonant_run(text):

    text = re.sub(r"[^a-z]", "", normalize(text))

    longest = 0
    current = 0

    for ch in text:

        if ch in "aeiou":
            current = 0
        else:
            current += 1
            longest = max(longest, current)

    return longest


def random_token_ratio(tokens):

    if not tokens:
        return 0.0

    suspicious = 0

    for token in tokens:

        if len(token) < 4:
            continue

        vr = vowel_ratio(token)

        cr = longest_consonant_run(token)

        if vr < 0.20 or cr >= 5:
            suspicious += 1

    return suspicious / len(tokens)


def structural_engine(row, context):

    score = 0
    reasons = []

    package = safe(
        row["android_package_name"]
    )

    entropy = package_entropy(package)

    digit_ratio = numeric_ratio(package)

    depth = package_depth(package)

    random_ratio = random_token_ratio(
        package_tokens(package)
    )

    # --------------------------------------------------
    # Entropy
    # --------------------------------------------------

    if entropy >= 4.8:

        score += 25
        reasons.append("entropy_high")

    elif entropy >= 4.3:

        score += 10
        reasons.append("entropy_medium")

    else:

        score -= 5
        reasons.append("entropy_normal")

    # --------------------------------------------------
    # Numeric Density
    # --------------------------------------------------

    if digit_ratio >= 0.40:

        score += 10
        reasons.append("numeric_density")

    # --------------------------------------------------
    # Numeric Cluster
    # --------------------------------------------------

    if has_numeric_cluster(package):

        score += 15
        reasons.append("numeric_cluster")

    # --------------------------------------------------
    # Package Depth
    # --------------------------------------------------

    if depth >= 8:

        score += 20
        reasons.append("package_depth_high")

    elif depth >= 6:

        score += 10
        reasons.append("package_depth_medium")

    # --------------------------------------------------
    # Repeated Segments
    # --------------------------------------------------

    if repeated_segments(package):

        score += 20
        reasons.append("repeated_segments")

    # --------------------------------------------------
    # Random Tokens
    # --------------------------------------------------

    if random_ratio >= 0.70:

        score += 25
        reasons.append("random_tokens_high")

    elif random_ratio >= 0.40:

        score += 10
        reasons.append("random_tokens_medium")

    score = max(
        -5,
        min(
            score,
            MAX_ENGINE_SCORE["structural"]
        )
    )

    return {

        "engine": "structural",

        "score": score,

        "reasons": reasons

    }
# ============================================================
# ENGINE 4 : VENDOR STABILITY
# ============================================================
def vendor_stability_engine(row, context):

    vendor = safe(row["vendor_name"])

    stats = context["vendor_namespace_stats"].get(vendor)

    if stats is None:

        return {
            "engine": "vendor_stability",
            "score": 0,
            "reasons": []
        }

    if stats["total"] < MIN_VENDOR_HISTORY:

        return {
            "engine": "vendor_stability",
            "score": 0,
            "reasons": ["insufficient_vendor_history"]
        }

    score = 0
    reasons = []

    current = namespace(
        row["android_package_name"]
    )

    namespace_ratio = (
        stats["counts"].get(current, 0)
        / stats["total"]
    )

    if namespace_ratio >= 0.80:

        score = -5
        reasons.append("vendor_namespace_consistent")

    elif namespace_ratio >= 0.50:

        reasons.append("vendor_namespace_partial")

    else:

        score = 20
        reasons.append("vendor_namespace_deviation")

    return {

        "engine": "vendor_stability",

        "score": score,

        "reasons": reasons

    }
# ============================================================
# ENGINE 5 : SUBMISSION PATTERN
# ============================================================

def submission_pattern_engine(row, context):

    vendor = safe(row["vendor_name"])

    group = context["vendor_groups"].get(vendor)

    if group is None:

        return {
            "engine": "submission",
            "score": 0,
            "reasons": []
        }

    score = 0
    reasons = []

    app_count = len(group)

    creation = pd.to_datetime(
        row["vendor_creation_date_utc"],
        errors="coerce"
    )

    latest = pd.to_datetime(
        row["last_submission_date_utc"],
        errors="coerce"
    )

    if pd.notna(creation) and pd.notna(latest):

        age_days = max(
            1,
            (latest - creation).days
        )

        apps_per_day = app_count / age_days

        if age_days <= 30 and app_count >= 10:

            score += 20
            reasons.append("new_vendor_many_apps")

        elif apps_per_day >= 1:

            score += 15
            reasons.append("high_submission_velocity")

        elif age_days >= 365 and app_count >= 10:

            score -= 5
            reasons.append("stable_vendor_history")

    score = max(
        -5,
        min(
            score,
            MAX_ENGINE_SCORE["submission"]
        )
    )

    return {

        "engine": "submission",

        "score": score,

        "reasons": reasons

    }


# ============================================================
# ENGINE 6 : PUBLISHER IDENTITY
# ============================================================

def publisher_identity_engine(row, context):

    score = 0
    reasons = []

    vendor = normalize(
        row["vendor_name"]
    )

    contact = normalize(
        row["contact_name"]
    )

    for value, label in [

        (vendor, "vendor"),

        (contact, "contact")

    ]:

        if not value:
            continue

        vr = vowel_ratio(value)

        cr = longest_consonant_run(value)

        entropy = package_entropy(value)

        if vr < 0.20:

            score += 3
            reasons.append(f"{label}_low_vowel_ratio")

        if cr >= 5:

            score += 3
            reasons.append(f"{label}_consonant_cluster")

        if entropy >= 4.2:

            score += 4
            reasons.append(f"{label}_high_entropy")

    score = min(
        score,
        MAX_ENGINE_SCORE["publisher"]
    )

    return {

        "engine": "publisher",

        "score": score,

        "reasons": reasons

    }
# ============================================================
# ENGINE 7 : DESCRIPTION CONSISTENCY
# ============================================================

def description_consistency_engine(row, context):

    score = 0
    reasons = []

    app = normalize(
        row["asin_display_name"]
    )

    description = normalize(

        row["vendor_long_desc1"]
        + " "
        + row["vendor_short_desc"]

    )

    if not description:

        return {

            "engine": "description",

            "score": 0,

            "reasons": [
                "missing_description"
            ]

        }

    words = description.split()

    # -----------------------------------------
    # Description Length
    # -----------------------------------------

    if len(words) < 5:

        score += 5
        reasons.append(
            "description_too_short"
        )

    # -----------------------------------------
    # Repeated Words
    # -----------------------------------------

    counts = Counter(words)

    repeated = sum(

        1

        for value in counts.values()

        if value >= 4

    )

    if repeated:

        score += 3
        reasons.append(
            "description_repetitive"
        )

    # -----------------------------------------
    # App Name Missing
    # -----------------------------------------

    app_tokens_set = set(
        app_tokens(app)
    )

    desc_tokens_set = set(
        description_tokens(description)
    )

    if app_tokens_set and not (

        app_tokens_set &
        desc_tokens_set

    ):

        score += 5

        reasons.append(
            "description_app_mismatch"
        )

    score = min(

        score,

        MAX_ENGINE_SCORE["description"]

    )

    return {

        "engine": "description",

        "score": score,

        "reasons": reasons

    }


# ============================================================
# ENGINE 8 : CROSS VENDOR IDENTITY REUSE
# ============================================================

def cross_vendor_engine(row, context):

    score = 0
    reasons = []

    vendor = safe(
        row["vendor_name"]
    )

    cross = context["cross_vendor"]

    package = namespace(
        row["android_package_name"]
    )

    binary = normalize(
        row["original_file_name"]
    )

    description = normalize(

        row["vendor_long_desc1"]
        + " "
        + row["vendor_short_desc"]

    )

    # -----------------------------------------
    # Package Reuse
    # -----------------------------------------

    package_vendors = cross["package"].get(

        package,

        set()

    )

    if len(package_vendors - {vendor}) >= 1:

        score += 20

        reasons.append(
            "cross_vendor_package"
        )

    # -----------------------------------------
    # Binary Reuse
    # -----------------------------------------

    binary_vendors = cross["binary"].get(

        binary,

        set()

    )

    if len(binary_vendors - {vendor}) >= 1:

        score += 15

        reasons.append(
            "cross_vendor_binary"
        )

    # -----------------------------------------
    # Description Reuse
    # -----------------------------------------

    if description:

        description_vendors = cross["description"].get(

            description,

            set()

        )

        if len(description_vendors - {vendor}) >= 1:

            score += 15

            reasons.append(
                "cross_vendor_description"
            )

    # -----------------------------------------
    # Strong Fingerprint
    # -----------------------------------------

    evidence = 0

    if "cross_vendor_package" in reasons:
        evidence += 1

    if "cross_vendor_binary" in reasons:
        evidence += 1

    if "cross_vendor_description" in reasons:
        evidence += 1

    if evidence >= 2:

        score += 10

        reasons.append(
            "cross_vendor_identity_reuse"
        )

    score = min(

        score,

        MAX_ENGINE_SCORE["cross_vendor"]

    )

    return {

        "engine": "cross_vendor",

        "score": score,

        "reasons": reasons

    }
# ============================================================
# RISK CLASSIFICATION
# ============================================================

def classify(score):

    if score >= HIGH_RISK_THRESHOLD:
        return "HIGH"

    if score >= MEDIUM_RISK_THRESHOLD:
        return "MEDIUM"

    return "LOW"


# ============================================================
# MASTER SCORING ENGINE
# ============================================================

def score_vendor(row, context):

    # --------------------------------------------------
    # Bronze vendors only
    # --------------------------------------------------

    trust = normalize(
        row["vendor_trust_tier"]
    )

    if "bronze" not in trust:

        return {

            "score": 0,

            "risk": "LOW",

            "reasons": [

                "non_bronze_vendor"

            ]

        }
    # --------------------------------------------------
    # Run Engines
    # --------------------------------------------------

    engines = [

        app_integrity_engine,

        historical_similarity_engine,

        structural_engine,

        vendor_stability_engine,

        submission_pattern_engine,

        publisher_identity_engine,

        description_consistency_engine,

        cross_vendor_engine

    ]

    total_score = 0

    all_reasons = []

    engine_scores = {}

    for engine in engines:

        result = engine(

            row,

            context

        )

        engine_scores[
            result["engine"]
        ] = result["score"]

        total_score += result["score"]

        all_reasons.extend(
            result["reasons"]
        )

    # --------------------------------------------------
    # Final Limits
    # --------------------------------------------------

    total_score = max(

        0,

        min(

            100,

            round(total_score)

        )

    )

    risk = classify(
        total_score
    )

    return {

        "score": total_score,

        "risk": risk,

        "reasons": sorted(
            set(all_reasons)
        ),

        "engine_scores": engine_scores

    }


# ============================================================
# DATAFRAME SCORING
# ============================================================

def score_dataframe(df, context):

    scores = []

    risks = []

    reasons = []

    engine_breakdown = []

    for _, row in df.iterrows():

        result = score_vendor(

            row,

            context

        )

        scores.append(
            result["score"]
        )

        risks.append(
            result["risk"]
        )

        reasons.append(

            " | ".join(

                result["reasons"]

            )

        )

        engine_breakdown.append(

            result["engine_scores"]

        )

    df = df.copy()

    df["score"] = scores

    df["risk"] = risks

    df["reasons"] = reasons

    df["engine_breakdown"] = [

        str(x)

        for x in engine_breakdown

    ]

    return df
# ============================================================
# MAIN
# ============================================================

def run():

    # -----------------------------------------
    # Load Input
    # -----------------------------------------

    input_file = latest_file("input")

    print(f"Loading input : {input_file}")

    df = load_dataframe(input_file)

    df = prepare_dataframe(df)

    # -----------------------------------------
    # Load Disabled Dataset
    # -----------------------------------------

    disabled_df = load_disabled_dataframe()

    if disabled_df is None:

        print("Disabled dataset : NOT FOUND")

    else:

        print(
            f"Disabled dataset loaded : {len(disabled_df)} rows"
        )

    # -----------------------------------------
    # Build Context
    # -----------------------------------------

    print("Building context...")

    context = build_context(
        df,
        disabled_df
    )

    print(
        f"Vendor Count : {len(context['vendor_groups'])}"
    )

    # -----------------------------------------
    # Run Fraud Engine
    # -----------------------------------------

    print("Running fraud engine...")

    result_df = score_dataframe(
        df,
        context
    )

    # -----------------------------------------
    # Output
    # -----------------------------------------

    output = output_file()

    result_df.to_csv(
        output,
        index=False
    )

    # -----------------------------------------
    # Summary
    # -----------------------------------------

    total = len(result_df)

    high = (
        result_df["risk"] == "HIGH"
    ).sum()

    medium = (
        result_df["risk"] == "MEDIUM"
    ).sum()

    low = (
        result_df["risk"] == "LOW"
    ).sum()

    bronze = (
        result_df["vendor_trust_tier"]
        .str.lower()
        .eq("bronze")
    ).sum()

    print()

    print("=" * 60)

    print("FRAUD ENGINE SUMMARY")

    print("=" * 60)

    print(f"Total Apps          : {total}")

    print(f"Bronze Apps         : {bronze}")

    print(f"HIGH Risk           : {high}")

    print(f"MEDIUM Risk         : {medium}")

    print(f"LOW Risk            : {low}")

    print()

    if total:

        print(
            f"HIGH %   : {(high/total)*100:.2f}%"
        )

        print(
            f"MEDIUM % : {(medium/total)*100:.2f}%"
        )

        print(
            f"LOW %    : {(low/total)*100:.2f}%"
        )

    print()

    print(f"Output Saved : {output}")

    print("=" * 60)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    run()