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
# STOP WORDS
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
# CACHE
# ============================================================

NORMALIZE_CACHE = {}
TOKEN_CACHE = {}
NAMESPACE_CACHE = {}
ENTROPY_CACHE = {}

# ============================================================
# HELPERS
# ============================================================

def safe(value):

    if pd.isna(value):
        return ""

    return str(value).strip()


def normalize(text):

    text = safe(text)

    if text in NORMALIZE_CACHE:
        return NORMALIZE_CACHE[text]

    value = text.lower()

    value = value.replace(".apk", "")

    value = re.sub(r"[._/\\-]", " ", value)

    value = re.sub(r"[^a-z0-9 ]", " ", value)

    value = re.sub(r"\s+", " ", value).strip()

    NORMALIZE_CACHE[text] = value

    return value


def tokenize(text, stopwords=None):

    key = (
        text,
        tuple(sorted(stopwords))
        if stopwords
        else ()
    )

    if key in TOKEN_CACHE:
        return TOKEN_CACHE[key]

    words = []

    for token in normalize(text).split():

        token = re.sub(r"\d+", "", token)

        if len(token) < 3:
            continue

        if stopwords and token in stopwords:
            continue

        words.append(token)

    TOKEN_CACHE[key] = words

    return words


def vendor_tokens(text):

    return tokenize(
        text,
        VENDOR_STOPWORDS
    )


def package_tokens(text):

    return tokenize(
        text,
        PACKAGE_STOPWORDS
    )


def app_tokens(text):

    return tokenize(text)


def binary_tokens(text):

    return tokenize(text)


def description_tokens(text):

    return tokenize(text)


def namespace(package):

    package = safe(package)

    if package in NAMESPACE_CACHE:
        return NAMESPACE_CACHE[package]

    parts = package.lower().split(".")

    if len(parts) >= 3:

        value = ".".join(parts[:3])

    else:

        value = package.lower()

    NAMESPACE_CACHE[package] = value

    return value


def similarity(a, b):

    return fuzz.ratio(
        normalize(a),
        normalize(b)
    )


def package_entropy(package):

    package = safe(package)

    if package in ENTROPY_CACHE:
        return ENTROPY_CACHE[package]

    if not package:

        ENTROPY_CACHE[package] = 0

        return 0

    counts = Counter(package)

    total = len(package)

    entropy = 0

    for count in counts.values():

        p = count / total

        entropy -= p * math.log2(p)

    ENTROPY_CACHE[package] = entropy

    return entropy


def package_depth(package):

    return len([
        x
        for x in safe(package).split(".")
        if x
    ])


def numeric_ratio(text):

    text = safe(text)

    if not text:
        return 0

    return sum(
        c.isdigit()
        for c in text
    ) / len(text)


def repeated_segments(package):

    parts = [
        p.lower()
        for p in safe(package).split(".")
        if p
    ]

    return len(parts) != len(set(parts))


def has_numeric_cluster(package):

    return bool(
        re.search(
            r"\d{3,}",
            safe(package)
        )
    )

# ============================================================
# FILE HELPERS
# ============================================================

def latest_file(folder):

    files = [

        os.path.join(folder, f)

        for f in os.listdir(folder)

        if f.endswith(
            (".csv", ".xlsx")
        )

    ]

    if not files:

        raise Exception(
            f"No input files in {folder}"
        )

    files.sort(
        key=os.path.getmtime
    )

    return files[-1]


def load_dataframe(path):

    if path.endswith(".csv"):
        return pd.read_csv(path)

    return pd.read_excel(path)


def output_file():

    os.makedirs(
        "output",
        exist_ok=True
    )

    return os.path.join(

        "output",

        f"fraud_output_{datetime.now():%Y%m%d_%H%M%S}.csv"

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
# LOAD DISABLED DATASET
# ============================================================

def latest_disabled_file():

    file = "disabled_vendors.csv"

    if os.path.exists(file):
        return file

    return None

def load_disabled_dataframe():

    file = latest_disabled_file()

    if file is None:
        return None

    return prepare_dataframe(
        pd.read_csv(file)
    )


# ============================================================
# PREPROCESS RECORDS
# ============================================================

def preprocess_records(df):

    records = []

    for row in df.itertuples(index=False):

        long_desc = safe(
            getattr(row, "vendor_long_desc1")
        )

        short_desc = safe(
            getattr(row, "vendor_short_desc")
        )

        description = (
            long_desc + " " + short_desc
        ).strip()

        record = {

            "vendor": safe(row.vendor_name),

            "contact": safe(row.contact_name),

            "trust": normalize(
                row.vendor_trust_tier
            ),

            "app": safe(
                row.asin_display_name
            ),

            "package": safe(
                row.android_package_name
            ),

            "binary": safe(
                row.original_file_name
            ),

            "description": description,

            "category": safe(
                row.category_name
            ),

            "vendor_created":
                safe(
                    row.vendor_creation_date_utc
                ),

            "submitted":
                safe(
                    row.last_submission_date_utc
                ),

            # -----------------------------
            # Cached values
            # -----------------------------

            "vendor_norm":
                normalize(
                    row.vendor_name
                ),

            "contact_norm":
                normalize(
                    row.contact_name
                ),

            "app_tokens":
                app_tokens(
                    row.asin_display_name
                ),

            "package_tokens":
                package_tokens(
                    row.android_package_name
                ),

            "binary_tokens":
                binary_tokens(
                    row.original_file_name
                ),

            "description_tokens":
                description_tokens(
                    description
                ),

            "namespace":
                namespace(
                    row.android_package_name
                ),

            "entropy":
                package_entropy(
                    row.android_package_name
                ),

            "depth":
                package_depth(
                    row.android_package_name
                ),

            "numeric_ratio":
                numeric_ratio(
                    row.android_package_name
                ),

            "numeric_cluster":
                has_numeric_cluster(
                    row.android_package_name
                ),

            "repeated_segments":
                repeated_segments(
                    row.android_package_name
                )

        }

        records.append(record)

    return records


# ============================================================
# BUILD CONTEXT
# ============================================================

def build_context(records, disabled_df):

    context = {}

    # ---------------------------------------
    # Vendor Groups
    # ---------------------------------------

    vendor_groups = defaultdict(list)

    for record in records:

        vendor_groups[
            record["vendor"]
        ].append(record)

    context["vendor_groups"] = vendor_groups

    # ---------------------------------------
    # Vendor Namespace Counts
    # ---------------------------------------

    vendor_namespace = {}

    for vendor, apps in vendor_groups.items():

        counter = Counter()

        for app in apps:

            counter[
                app["namespace"]
            ] += 1

        vendor_namespace[vendor] = {

            "count": len(apps),

            "namespace_counter": counter

        }

    context["vendor_namespace"] = vendor_namespace

    # ---------------------------------------
    # Cross Vendor Index
    # ---------------------------------------

    cross = {

        "package": defaultdict(set),

        "binary": defaultdict(set),

        "description": defaultdict(set)

    }

    for app in records:

        cross["package"][
            app["namespace"]
        ].add(app["vendor"])

        cross["binary"][
            normalize(
                app["binary"]
            )
        ].add(app["vendor"])

        cross["description"][
            normalize(
                app["description"]
            )
        ].add(app["vendor"])

    context["cross"] = cross

    # ---------------------------------------
    # Historical Indexes
    # ---------------------------------------

    history = {

        "vendor_index": defaultdict(list),

        "package_index": defaultdict(list),

        "binary_index": defaultdict(list),

        "description_index": defaultdict(list),

        "vendor_token": defaultdict(set),

        "package_token": defaultdict(set),

        "binary_token": defaultdict(set),

        "description_token": defaultdict(set)

    }

    if disabled_df is not None:

        for row in disabled_df.itertuples(index=False):

            vendor = normalize(row.vendor_name)

            package = namespace(row.android_package_name)

            binary = normalize(row.original_file_name)

            description = normalize(

                safe(row.vendor_long_desc1)
                + " " +
                safe(row.vendor_short_desc)

            )

            # Exact indexes

            history["vendor_index"][vendor].append(vendor)
            history["package_index"][package].append(package)
            history["binary_index"][binary].append(binary)
            history["description_index"][description].append(description)

            # ---------------------------------------
            # Token indexes
            # ---------------------------------------

            for token in vendor_tokens(vendor):
                history["vendor_token"][token].add(vendor)

            for token in package_tokens(package):
                history["package_token"][token].add(package)

            for token in binary_tokens(binary):
                history["binary_token"][token].add(binary)

            for token in description_tokens(description):
                history["description_token"][token].add(description)
            

    context["history"] = history

    return context
# ============================================================
# ENGINE HELPERS
# ============================================================

def token_overlap(left, right):

    if not left or not right:
        return 0.0

    left = set(left)
    right = set(right)

    return len(left & right) / len(left | right)


def vowel_ratio(text):

    text = re.sub(r"[^a-z]", "", normalize(text))

    if not text:
        return 0

    vowels = sum(
        ch in "aeiou"
        for ch in text
    )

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

            longest = max(
                longest,
                current
            )

    return longest


def random_token_ratio(tokens):

    if not tokens:
        return 0

    suspicious = 0

    for token in tokens:

        if len(token) < 4:
            continue

        if (
            vowel_ratio(token) < 0.20
            or
            longest_consonant_run(token) >= 5
        ):

            suspicious += 1

    return suspicious / len(tokens)


# ============================================================
# ENGINE 1 : APP INTEGRITY
# ============================================================

def app_integrity_engine(record, context):

    score = 0

    reasons = []

    similarities = []

    app = record["app_tokens"]

    package = record["package_tokens"]

    binary = record["binary_tokens"]

    if app and package:

        value = token_overlap(
            app,
            package
        )

        similarities.append(value)

        if value < 0.30:
            reasons.append(
                "app_package_mismatch"
            )

    if app and binary:

        value = token_overlap(
            app,
            binary
        )

        similarities.append(value)

        if value < 0.30:
            reasons.append(
                "app_binary_mismatch"
            )

    if package and binary:

        value = token_overlap(
            package,
            binary
        )

        similarities.append(value)

        if value < 0.30:
            reasons.append(
                "package_binary_mismatch"
            )

    if similarities:

        integrity = (
            sum(similarities)
            / len(similarities)
        )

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
# ENGINE 2 : STRUCTURAL
# ============================================================

def structural_engine(record, context):

    score = 0

    reasons = []

    if record["entropy"] >= 4.8:

        score += 25

        reasons.append(
            "entropy_high"
        )

    elif record["entropy"] >= 4.3:

        score += 10

        reasons.append(
            "entropy_medium"
        )

    else:

        score -= 5

    if record["numeric_ratio"] >= 0.40:

        score += 10

        reasons.append(
            "numeric_density"
        )

    if record["numeric_cluster"]:

        score += 15

        reasons.append(
            "numeric_cluster"
        )

    if record["depth"] >= 8:

        score += 20

        reasons.append(
            "package_depth_high"
        )

    elif record["depth"] >= 6:

        score += 10

        reasons.append(
            "package_depth_medium"
        )

    if record["repeated_segments"]:

        score += 20

        reasons.append(
            "repeated_segments"
        )

    random_ratio = random_token_ratio(
        record["package_tokens"]
    )

    if random_ratio >= 0.70:

        score += 25

        reasons.append(
            "random_tokens_high"
        )

    elif random_ratio >= 0.40:

        score += 10

        reasons.append(
            "random_tokens_medium"
        )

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
# ENGINE 3 : VENDOR STABILITY
# ============================================================

def vendor_stability_engine(record, context):

    vendor = record["vendor"]

    stats = context["vendor_namespace"].get(vendor)

    if not stats:

        return {

            "engine": "vendor_stability",

            "score": 0,

            "reasons": []

        }

    if stats["count"] < MIN_VENDOR_HISTORY:

        return {

            "engine": "vendor_stability",

            "score": 0,

            "reasons": [
                "insufficient_vendor_history"
            ]

        }

    ratio = (

        stats["namespace_counter"].get(

            record["namespace"],

            0

        )

        /

        stats["count"]

    )

    score = 0

    reasons = []

    if ratio >= 0.80:

        score = -5

        reasons.append(
            "vendor_namespace_consistent"
        )

    elif ratio < 0.50:

        score = 20

        reasons.append(
            "vendor_namespace_deviation"
        )

    return {

        "engine": "vendor_stability",

        "score": score,

        "reasons": reasons

    }


# ============================================================
# ENGINE 4 : SUBMISSION PATTERN
# ============================================================

def submission_pattern_engine(record, context):

    score = 0

    reasons = []

    vendor = record["vendor"]

    apps = context["vendor_groups"][vendor]

    app_count = len(apps)

    created = pd.to_datetime(
        record["vendor_created"],
        errors="coerce"
    )

    submitted = pd.to_datetime(
        record["submitted"],
        errors="coerce"
    )

    if pd.notna(created) and pd.notna(submitted):

        age = max(
            1,
            (submitted - created).days
        )

        velocity = app_count / age

        if age <= 30 and app_count >= 10:

            score += 20

            reasons.append(
                "new_vendor_many_apps"
            )

        elif velocity >= 1:

            score += 15

            reasons.append(
                "high_submission_velocity"
            )

        elif age >= 365 and app_count >= 10:

            score -= 5

            reasons.append(
                "stable_vendor_history"
            )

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
# ENGINE 5 : HISTORICAL SIMILARITY
# ============================================================

def best_similarity(value, candidates, threshold=0):

    if not value or not candidates:
        return 0

    best = 0

    value = normalize(value)

    for candidate in candidates:

        score = fuzz.ratio(value, candidate)

        if score > best:

            best = score

            # Early exit once we've reached the required similarity
            if best >= threshold:
                return best

    return best
def get_candidates(text, tokenizer, index):

    candidates = set()

    for token in tokenizer(text):

        candidates.update(
            index.get(token, ())
        )

    return candidates


def get_vendor_candidates(vendor, history):

    return get_candidates(
        vendor,
        vendor_tokens,
        history["vendor_token"]
    )


def get_package_candidates(package, history):

    return get_candidates(
        package,
        package_tokens,
        history["package_token"]
    )


def get_binary_candidates(binary, history):

    return get_candidates(
        binary,
        binary_tokens,
        history["binary_token"]
    )


def get_description_candidates(description, history):

    return get_candidates(
        description,
        description_tokens,
        history["description_token"]
    )


def historical_similarity_engine(record, context):

    history = context["history"]

    score = 0
    reasons = []

    # ---------------------------------------
    # Vendor
    # ---------------------------------------

    vendor = record["vendor_norm"]

    if vendor in history["vendor_index"]:

        score += 40
        reasons.append("historical_vendor_exact")

    else:

        vendor_candidates = get_vendor_candidates(
            vendor,
            history
        )

        vendor_score = best_similarity(
            vendor,
            vendor_candidates,
            VENDOR_SIMILARITY
        )

        if vendor_score >= VENDOR_SIMILARITY:

            score += 25
            reasons.append("historical_vendor_similar")

    # ---------------------------------------
    # Package
    # ---------------------------------------

    package = record["namespace"]

    if package in history["package_index"]:

        score += 40
        reasons.append("historical_package_exact")

    else:

        package_candidates = get_package_candidates(
            package,
            history
        )

        package_score = best_similarity(
            package,
            package_candidates,
            PACKAGE_SIMILARITY
        )

        if package_score >= PACKAGE_SIMILARITY:

            score += 30
            reasons.append("historical_package_similar")

    # ---------------------------------------
    # Binary
    # ---------------------------------------

    binary = normalize(record["binary"])

    if binary in history["binary_index"]:

        score += 30
        reasons.append("historical_binary_exact")

    else:

        binary_candidates = get_binary_candidates(
            binary,
            history
        )

        binary_score = best_similarity(
            binary,
            binary_candidates,
            BINARY_SIMILARITY
        )

        if binary_score >= BINARY_SIMILARITY:

            score += 20
            reasons.append("historical_binary_similar")

    # ---------------------------------------
    # Description
    # ---------------------------------------

    description = normalize(record["description"])

    if description in history["description_index"]:

        score += 30
        reasons.append("historical_description_exact")

    else:

        description_candidates = get_description_candidates(
            description,
            history
        )

        desc_score = best_similarity(
            description,
            description_candidates,
            DESCRIPTION_SIMILARITY
        )

        if desc_score >= DESCRIPTION_SIMILARITY:

            score += 20
            reasons.append("historical_description_similar")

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
# ENGINE 6 : CROSS VENDOR
# ============================================================

def cross_vendor_engine(record, context):

    score = 0

    reasons = []

    vendor = record["vendor"]

    cross = context["cross"]

    package_hits = len(
        cross["package"][record["namespace"]] - {vendor}
    )

    binary_hits = len(
        cross["binary"][normalize(record["binary"])] - {vendor}
    )

    description_hits = len(
        cross["description"][normalize(record["description"])] - {vendor}
    )

    evidence = 0

    if package_hits:

        score += 20

        evidence += 1

        reasons.append("cross_vendor_package")

    if binary_hits:

        score += 15

        evidence += 1

        reasons.append("cross_vendor_binary")

    if description_hits:

        score += 15

        evidence += 1

        reasons.append("cross_vendor_description")

    if evidence >= 2:

        score += 10

        reasons.append("cross_vendor_identity_reuse")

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
# ENGINE 7 : PUBLISHER IDENTITY
# ============================================================

def publisher_identity_engine(record, context):

    score = 0

    reasons = []

    for value, label in [

        (record["vendor_norm"], "vendor"),

        (record["contact_norm"], "contact")

    ]:

        if not value:
            continue

        if vowel_ratio(value) < 0.20:

            score += 3

            reasons.append(f"{label}_low_vowel_ratio")

        if longest_consonant_run(value) >= 5:

            score += 3

            reasons.append(f"{label}_consonant_cluster")

        if package_entropy(value) >= 4.2:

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
# ENGINE 8 : DESCRIPTION
# ============================================================

def description_consistency_engine(record, context):

    score = 0

    reasons = []

    tokens = record["description_tokens"]

    if len(tokens) < 5:

        score += 5

        reasons.append("description_too_short")

    counts = Counter(tokens)

    repeated = sum(

        1

        for count in counts.values()

        if count >= 4

    )

    if repeated:

        score += 3

        reasons.append("description_repetitive")

    if record["app_tokens"]:

        overlap = set(record["app_tokens"]) & set(tokens)

        if not overlap:

            score += 5

            reasons.append("description_app_mismatch")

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
# RISK CLASSIFICATION
# ============================================================

def classify(score):

    if score >= HIGH_RISK_THRESHOLD:
        return "HIGH"

    if score >= MEDIUM_RISK_THRESHOLD:
        return "MEDIUM"

    return "LOW"


# ============================================================
# MASTER SCORING
# ============================================================

def score_record(record, context):

    # --------------------------------------------------------
    # Bronze Vendors Only
    # --------------------------------------------------------

    if "bronze" not in record["trust"]:

        return {

            "score": 0,

            "risk": "LOW",

            "reasons": ["non_bronze_vendor"],

            "engine_scores": {}

        }

    engines = [

        app_integrity_engine,

        structural_engine,

        vendor_stability_engine,

        submission_pattern_engine,

        historical_similarity_engine,

        cross_vendor_engine,

        publisher_identity_engine,

        description_consistency_engine

    ]

    total = 0

    reasons = []

    engine_scores = {}

    for engine in engines:

        result = engine(
            record,
            context
        )

        total += result["score"]

        reasons.extend(
            result["reasons"]
        )

        engine_scores[
            result["engine"]
        ] = result["score"]

    total = max(
        0,
        min(
            100,
            round(total)
        )
    )

    return {

        "score": total,

        "risk": classify(total),

        "reasons": sorted(
            set(reasons)
        ),

        "engine_scores": engine_scores

    }


# ============================================================
# SCORE ALL RECORDS
# ============================================================

def score_records(df, records, context):

    output = df.copy()

    scores = []
    risks = []
    reasons = []
    engine_scores = []

    total = len(records)

    for index, record in enumerate(records, start=1):

        if index % 5000 == 0:
            print(f"Processed {index:,}/{total:,}")

        result = score_record(
            record,
            context
        )

        scores.append(result["score"])
        risks.append(result["risk"])
        reasons.append(
            " | ".join(result["reasons"])
        )
        engine_scores.append(
            result["engine_scores"]
        )

    output["score"] = scores
    output["risk"] = risks
    output["reasons"] = reasons

    # One column per engine
    output["app_integrity_score"] = [
        x.get("app_integrity", 0) for x in engine_scores
    ]

    output["structural_score"] = [
        x.get("structural", 0) for x in engine_scores
    ]

    output["vendor_stability_score"] = [
        x.get("vendor_stability", 0) for x in engine_scores
    ]

    output["submission_score"] = [
        x.get("submission", 0) for x in engine_scores
    ]

    output["historical_score"] = [
        x.get("historical", 0) for x in engine_scores
    ]

    output["cross_vendor_score"] = [
        x.get("cross_vendor", 0) for x in engine_scores
    ]

    output["publisher_score"] = [
        x.get("publisher", 0) for x in engine_scores
    ]

    output["description_score"] = [
        x.get("description", 0) for x in engine_scores
    ]

    output["engine_scores"] = [
        str(x) for x in engine_scores
    ]

    return output

# ============================================================
# MAIN
# ============================================================

def run():

    start_time = datetime.now()

    # --------------------------------------------------------
    # Load Input
    # --------------------------------------------------------

    input_file = latest_file("input")

    print(f"\nLoading input : {input_file}")

    df = load_dataframe(input_file)

    df = prepare_dataframe(df)

    print(f"Loaded {len(df):,} rows")

    # --------------------------------------------------------
    # Disabled Dataset
    # --------------------------------------------------------

    disabled_df = load_disabled_dataframe()

    if disabled_df is None:

        print("Disabled dataset : NOT FOUND")

    else:

        print(
            f"Disabled dataset : {len(disabled_df):,} rows"
        )

    # --------------------------------------------------------
    # Preprocess
    # --------------------------------------------------------

    print("\nPreprocessing records...")

    records = preprocess_records(df)

    print(f"Prepared {len(records):,} records")

    # --------------------------------------------------------
    # Context
    # --------------------------------------------------------

    print("Building context...")

    context = build_context(
        records,
        disabled_df
    )

    print(
        f"Unique Vendors : {len(context['vendor_groups']):,}"
    )

    # --------------------------------------------------------
    # Run Engine
    # --------------------------------------------------------

    print("\nRunning fraud engine...")

    result_df = score_records(df, records, context)
    # --------------------------------------------------------
    # Save Output
    # --------------------------------------------------------

    output = output_file()

    result_df.to_csv(
        output,
        index=False
    )

    # --------------------------------------------------------
    # Summary
    # --------------------------------------------------------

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
        result_df.get("vendor_trust_tier", "")
        .str.contains(
            "bronze",
            case=False,
            na=False
        )
    ).sum()

    elapsed = datetime.now() - start_time

    print("\n" + "=" * 60)

    print("FRAUD ENGINE SUMMARY")

    print("=" * 60)

    print(f"Total Apps      : {total:,}")

    print(f"Bronze Apps     : {bronze:,}")

    print(f"HIGH            : {high:,}")

    print(f"MEDIUM          : {medium:,}")

    print(f"LOW             : {low:,}")

    print()

    if total:

        print(f"HIGH %   : {(high/total)*100:.2f}%")

        print(f"MEDIUM % : {(medium/total)*100:.2f}%")

        print(f"LOW %    : {(low/total)*100:.2f}%")

    print()

    print(f"Execution Time : {elapsed}")

    print(f"Output File    : {output}")

    print("=" * 60)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    run()