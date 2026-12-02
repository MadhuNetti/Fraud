#!/usr/bin/env python3
"""
Fraud_detection_Full
Author: Madhu

Flow:
1. Copycat detection
2. Piracy detection
3. Structural risk
4. App scoring
5. Vendor aggregation + clustering
6. Trust tier overrides
"""

import os
import sys
import re
import glob
import math
import datetime
import unicodedata
from collections import Counter, defaultdict
from functools import lru_cache
from difflib import SequenceMatcher

import pandas as pd

from data.copycat_keywords import LEVEL1_KEYWORDS
from data.copycat_families import COPYCAT_FAMILIES
from data.piracy_keywords import (
    KNOWN_IPTV_BRANDS,
    _STREAMING_BRANDS,
    _STREAMING_CORE,
    _WEAK_TOKENS,
    _FIELD_WEIGHTS,
)

# =====================================================
# CONFIG
# =====================================================

DISABLED_FILE = "disabled_vendors.csv"
INPUT_DIR = "input"
OUTPUT_DIR = "output"

SCORE_THRESH_HIGH = 70
SCORE_THRESH_MED = 40

LOW_THRESHOLD = 40
CLUSTER_PENALTY_VALUE = 10
CLUSTER_MIN_APPS = 3

LEET_MAP = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a",
    "5": "s", "7": "t", "@": "a", "$": "s", "+": "t"
})

# =====================================================
# NORMALIZATION
# =====================================================

@lru_cache(maxsize=16384)
def normalize_text(s: str) -> str:
    if not s:
        return ""
    s = unicodedata.normalize("NFKD", str(s).lower())
    s = s.translate(LEET_MAP)
    return re.sub(r"[^a-z0-9]+", "", s)


@lru_cache(maxsize=16384)
def normalize_words(s: str) -> str:
    if not s:
        return ""
    s = unicodedata.normalize("NFKD", str(s).lower())
    s = s.translate(LEET_MAP)
    return re.sub(r"[^a-z0-9]+", " ", s).strip()


@lru_cache(maxsize=16384)
def tokenize_words(s: str):
    return re.findall(r"[a-z]+", str(s).lower()) if s else []


def similarity(a: str, b: str) -> float:
    return SequenceMatcher(None, a or "", b or "").ratio()

# =====================================================
# DATE / AGE
# =====================================================

@lru_cache(maxsize=4096)
def _parse_date_safe(s: str):
    if not s:
        raise ValueError
    s = str(s).strip()
    try:
        return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        pass
    for fmt in (
        "%Y-%m-%d",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%d/%m/%Y",
        "%d/%m/%Y %H:%M",
    ):
        try:
            return datetime.datetime.strptime(s, fmt)
        except Exception:
            continue
    raise ValueError


def get_vendor_age_months(row):
    date_str = (
        row.get("vendor_creation_date_utc", "")
        or row.get("vendor_creation_date", "")
    )
    if not date_str:
        return None
    try:
        created = _parse_date_safe(date_str)
        days = (datetime.datetime.utcnow() - created).days
        return max(0, days // 30)
    except Exception:
        return None


def get_vendor_age_months_from_row(row):
    return get_vendor_age_months(row)

# =====================================================
# COUNTRY
# =====================================================

_COUNTRY_PENALTY_MAP = {
    "GERMANY": 20, "SPAIN": 20, "VIETNAM": 20, "ALBANIA": 20, "CROATIA": 20,
    "ITALY": 12, "TURKEY": 12, "INDIA": 12, "INDONESIA": 12,
    "FRANCE": 6, "BRAZIL": 6, "POLAND": 6, "PHILIPPINES": 6,
}

def get_country_penalty(country: str) -> int:
    return _COUNTRY_PENALTY_MAP.get(str(country).upper(), 10)


def pk_safe(country: str) -> bool:
    return str(country).upper() in ("PK", "PAKISTAN")

# =====================================================
# I/O
# =====================================================

def load_csv(path: str) -> pd.DataFrame:
    return pd.read_csv(path, dtype=str, keep_default_na=False)


def find_latest_input():
    files = glob.glob(os.path.join(INPUT_DIR, "*.csv"))
    return max(files, key=os.path.getmtime) if files else None

# =====================================================
# COPYCAT ENGINE
# =====================================================

def copycat_check_clean(row):
    FIELDS = {
        "title": row.get("asin_display_name", ""),
        "pkg": row.get("android_package_name", ""),
        "file": row.get("original_file_name", ""),
        "vendor": row.get("vendor_name", ""),
    }

    category = (row.get("category_name_path", "") or "").lower()

    def family_allowed():
        if "game" in category:
            return True
        text = " ".join(FIELDS.values()).lower()
        return any(w in text for w in (
            "game","games","play","player","run","escape",
            "craft","crafting","world","survival","obby"
        ))

    allow_families = family_allowed()
    hits = []

    for kw in LEVEL1_KEYWORDS:
        kw_norm = normalize_text(kw)
        for field, val in FIELDS.items():
            if kw_norm and kw_norm in normalize_text(val):
                hits.append(f"copycat:{kw}:{field}")

    for fam in COPYCAT_FAMILIES.values():
        for phrase in fam.get("phrases", []):
            ph = normalize_text(phrase)
            for field, val in FIELDS.items():
                if ph and ph in normalize_text(val) and allow_families:
                    hits.append(f"{fam['label']}:{field}")

    for fam in COPYCAT_FAMILIES.values():
        tokens = fam.get("tokens", set())
        contexts = fam.get("context", set())
        for field, val in FIELDS.items():
            norm = normalize_text(val)
            if not norm:
                continue
            if (
                any(normalize_text(t) in norm for t in tokens)
                and any(normalize_text(c) in norm for c in contexts)
                and allow_families
            ):
                hits.append(fam["label"])
                break

    if not hits:
        return 0, None

    return 95, ",".join(sorted(set(hits)))

# =====================================================
# PIRACY ENGINE
# =====================================================

def has_known_iptv_brand(text):
    text_norm = normalize_text(text or "")
    return any(normalize_text(b) in text_norm for b in KNOWN_IPTV_BRANDS)


def has_hard_iptv(text):
    return any(x in (text or "") for x in (
        "m3u","m3u8","xtream","epg","vod",
        "portal.php","tvportal","stalkerportal","ministra"
    ))


def is_non_video_category(cat):
    return any(x in (cat or "").lower() for x in (
        "tools","utility","utilities","personalization","wallpaper",
        "launcher","productivity","weather","fitness","health",
        "education","kids","kids & family","finance","shopping",
        "business","music","radio","podcast","news"
    ))

_RE_M3U = re.compile(r"\.m3u8?\b|\bm3u8?\b", re.I)
_RE_XTREAM = re.compile(r"\bxtream\b|xtream[-_]code", re.I)
_RE_PORTAL = re.compile(r"portal\.php", re.I)
_RE_PLAYLIST = re.compile(r"\bplaylist\b", re.I)
_RE_URLAPI = re.compile(r"\b(epg|vod|stream\.php|api/login|/api/)\b", re.I)


def detect_piracy(row):
    title = (row.get("asin_display_name","") or "").lower()
    short = (row.get("vendor_short_desc","") or "").lower()
    longd = (row.get("vendor_long_desc1","") or "").lower()
    pkg = (row.get("android_package_name","") or "").lower()
    cat = (row.get("category_name_path","") or "").lower()
    vendor = (row.get("vendor_name","") or "").lower()

    brand_text = " ".join((title, pkg, vendor))
    if has_known_iptv_brand(brand_text):
        return True, "iptv", 95, ["known_iptv_brand"]

    raw = " ".join((title, short, longd, pkg, cat, vendor))
    if is_non_video_category(cat) and not has_hard_iptv(raw):
        return False, None, 0, []

    iptv_hits = {s for s in (
        "iptv","iptvpro","iboplayer","iboplayerpro","iboplay",
        "m3u","m3u8","xtream","xstream","stbemu","smarters",
        "tivimate","ottplayer","portal.php",
        "stalkerportal","xmltv"
    ) if s in raw}

    url_hits = []
    if _RE_M3U.search(raw): url_hits.append("m3u")
    if _RE_XTREAM.search(raw): url_hits.append("xtream")
    if _RE_PORTAL.search(raw): url_hits.append("portal")
    if _RE_PLAYLIST.search(raw): url_hits.append("playlist")
    if _RE_URLAPI.search(raw): url_hits.append("url_api")

    if iptv_hits or url_hits:
        return True, "iptv", 95, sorted(iptv_hits | set(url_hits))

    SAFE_CONTEXT = {
        "remote","remote-control","remotecontrol","tv-remote",
        "wallpaper","wallpapers","personalization","camera",
        "photo","editor","slideshow","weather","fitness",
        "health","home","smarthome","automation","tools",
        "utility","utilities","ringtones","ringtone"
    }

    if any(k in raw for k in SAFE_CONTEXT):
        return False, None, 0, []

    fields = {
        "pkg": pkg, "title": title, "short": short,
        "long": longd, "vendor": vendor, "cat": cat
    }

    score = 0.0
    matched = []

    for b in _STREAMING_BRANDS:
        for f, txt in fields.items():
            if re.search(r"\b" + re.escape(b) + r"\b", txt):
                score += 20 * _FIELD_WEIGHTS.get(f, 1.0)
                matched.append(f"{b}:{f}")
                break

    for t in _STREAMING_CORE:
        for f, txt in fields.items():
            if re.search(r"\b" + re.escape(t) + r"\b", txt):
                score += 10 * _FIELD_WEIGHTS.get(f, 1.0)
                matched.append(f"{t}:{f}")
                break

    for w in _WEAK_TOKENS:
        for f, txt in fields.items():
            if re.search(r"\b" + re.escape(w) + r"\b", txt):
                score += 4 * _FIELD_WEIGHTS.get(f, 1.0)
                matched.append(f"{w}:{f}")
                break

    if "game" in cat:
        score = max(score - 10, 0)

    if score >= 50 and any(v in raw for v in ("video","movie","movies","watch","tv","stream")):
        return True, "streaming", 92, matched

    return False, None, 0, []

# =====================================================
# STRUCTURAL ENGINE, AGGREGATION, MAIN
# =====================================================

def segment_entropy(text):
    if not text:
        return 0.0
    freq = Counter(text)
    total = len(text)
    ent = 0.0
    for c in freq.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent


def extract_struct(pkg):
    pkg = (pkg or "").lower().strip()
    if not pkg:
        return {"random": [], "numeric": [], "entropy": {}}

    segs = pkg.split(".")
    random_segs, numeric_segs, entropy_map = [], [], {}

    for s in segs:
        e = segment_entropy(s)
        entropy_map[s] = e
        if e > 2.8 or not any(v in s for v in "aeiou"):
            random_segs.append(s)
        if s.isdigit():
            numeric_segs.append(s)

    return {"random": random_segs, "numeric": numeric_segs, "entropy": entropy_map}


def vowel_ratio(s):
    s = re.sub(r"[^a-z]", "", str(s).lower())
    return sum(c in "aeiou" for c in s) / len(s) if s else 0.0


def consonant_run_ratio(s):
    s = re.sub(r"[^a-z]", "", str(s).lower())
    runs = re.findall(r"[bcdfghjklmnpqrstvwxyz]+", s)
    return max((len(r) for r in runs), default=0) / len(s) if s else 0.0


def extract_patterns(df):
    PAT = {"prefixes": set(), "vendor_sigs": [], "ngrams": set()}
    if df is None or len(df) == 0:
        return PAT

    prefix_counter, vendor_counter, ngram_counter = Counter(), Counter(), Counter()

    for _, r in df.iterrows():
        vendor = tokenize_words(r.get("vendor_name", ""))
        title = tokenize_words(r.get("asin_display_name", ""))
        pkg = r.get("android_package_name", "") or ""

        if "." in pkg:
            prefix_counter[pkg.split(".")[1]] += 1

        for t in vendor:
            vendor_counter[t] += 1

        for n in (2, 3):
            for i in range(len(title) - n + 1):
                ngram_counter[" ".join(title[i:i+n])] += 1

    for p, c in prefix_counter.items():
        if c >= 3:
            PAT["prefixes"].add(p)

    for v, c in vendor_counter.items():
        if c >= 4:
            if vowel_ratio(v) < 0.30 or consonant_run_ratio(v) > 0.40:
                PAT["vendor_sigs"].append(
                    re.compile(r"\b" + re.escape(v) + r"\b", re.I)
                )

    for ng, c in ngram_counter.items():
        if c >= 4:
            PAT["ngrams"].add(ng)

    return PAT


def structural_v2(row, patterns, is_pk):
    vendor = row.get("vendor_name", "") or ""
    pkg = row.get("android_package_name", "") or ""
    title = row.get("asin_display_name", "") or ""

    score, reasons = 0, []

    vr, cr = vowel_ratio(vendor), consonant_run_ratio(vendor)
    longest = max((len(t) for t in tokenize_words(vendor)), default=0)

    if not is_pk and ((vr < 0.30 and cr > 0.40) or longest >= 12):
        score += 20
        reasons.append("vendor_synthetic")

    prefix = pkg.split(".")[1] if "." in pkg else pkg
    if prefix and not set(tokenize_words(prefix)) & set(tokenize_words(vendor)):
        score += 12 if not is_pk else 3
        reasons.append("prefix_mismatch")

    struct = extract_struct(pkg)

    if any(e >= 3.5 for e in struct["entropy"].values()):
        score += 5
        reasons.append("entropy")

    if struct["numeric"]:
        score += 4

    if struct["random"]:
        score += 5
        reasons.append("random")

    if not is_pk:
        score += get_country_penalty(row.get("vendor_country", ""))
        reasons.append("country_risk")

    age = get_vendor_age_months(row)
    if age is not None:
        if age < 3:
            score += 15
            reasons.append("vendor_age_0_3m")
        elif age < 6:
            score += 10
            reasons.append("vendor_age_3_6m")
        elif age < 12:
            score += 5
            reasons.append("vendor_age_6_12m")

    learned = []
    if prefix in patterns.get("prefixes", set()):
        learned.append("prefix")
    for sig in patterns.get("vendor_sigs", []):
        if sig.search(vendor):
            learned.append("vendor")
    title_words = " ".join(tokenize_words(title))
    for ng in patterns.get("ngrams", set()):
        if ng in title_words:
            learned.append("ngram")

    return min(score, 100), reasons, learned


def score_app(row, patterns):
    cc_score, cc_reason = copycat_check_clean(row)
    if cc_score and cc_reason:
        return min(cc_score, 100), cc_reason

    piracy_hit, ptype, pscore, matched = detect_piracy(row)
    if piracy_hit:
        return pscore, f"domain:piracy_{ptype}" + (
            f"({','.join(matched)})" if matched else ""
        )

    is_pk = pk_safe(row.get("vendor_country", ""))
    s_score, s_reasons, learned = structural_v2(row, patterns, is_pk)

    parts = []
    if s_reasons:
        parts.append("struct:" + ",".join(s_reasons))
    if learned:
        parts.append("learned:" + ",".join(learned))
    if not parts:
        parts.append("no_copycat")

    return min(s_score, 100), " | ".join(parts)


def aggregate_vendor(df):
    out = {}

    for vendor_code, sub in df.groupby("vendor_code"):
        top = sub.sort_values("app_fraud_score", ascending=False).iloc[0]
        top_score = float(top["app_fraud_score"])
        top_reason = str(top["app_reason"] or "")
        trigger_asin = top.get("asin", "")

        age_vals = [x for x in sub["vendor_age_months"] if str(x).strip()]
        vendor_age_months = int(age_vals[0]) if age_vals else None

        copycats = set()
        for r in sub["app_reason"]:
            copycats.update(
                re.findall(r"copycat:([a-z0-9_:]+)", str(r).lower())
            )

        vendor_reason = (
            "copycat:" + ",".join(sorted(copycats))
            if copycats else "no_copycat"
        )

        if "struct:" in top_reason:
            vendor_reason += " | " + top_reason

        cluster_penalty = 0
        low_struct = sum(
            1 for _, r in sub.iterrows()
            if float(r["app_fraud_score"]) < LOW_THRESHOLD
            and "struct:" in str(r["app_reason"])
        )

        if vendor_age_months is not None and vendor_age_months < 3 and low_struct >= CLUSTER_MIN_APPS:
            cluster_penalty = CLUSTER_PENALTY_VALUE
            vendor_reason += f" | vendor_cluster_age_penalty_{cluster_penalty}"

        iptv_count = sum("domain:piracy_iptv" in str(r).lower() for r in sub["app_reason"])
        streaming_count = sum("domain:piracy_streaming" in str(r).lower() for r in sub["app_reason"])

        base_score = top_score
        if iptv_count >= 2:
            base_score = max(base_score, 95)
            vendor_reason += f" | vendor_multiple_iptv_apps_{iptv_count}"
        if streaming_count >= 3:
            base_score = max(base_score, 92)
            vendor_reason += f" | vendor_multiple_streaming_apps_{streaming_count}"

        final_score = min(base_score + cluster_penalty, 100)
        label = "HIGH" if final_score >= SCORE_THRESH_HIGH else "MEDIUM" if final_score >= SCORE_THRESH_MED else "LOW"

        tier = str(top.get("vendor_trust_tier", "")).lower()
        if "gold" in tier:
            final_score, label = 25, "LOW"
            vendor_reason += " | trusted_vendor_gold_override"
        elif "platinum" in tier:
            final_score, label = 15, "LOW"
            vendor_reason += " | trusted_vendor_platinum_override"

        out[vendor_code] = {
            "vendor_fraud_score": final_score,
            "vendor_risk_label": label,
            "trigger_asin": trigger_asin,
            "trigger_reasons": vendor_reason
        }

    return out


def main():
    os.makedirs(INPUT_DIR, exist_ok=True)
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    df_disabled = load_csv(DISABLED_FILE) if os.path.exists(DISABLED_FILE) else pd.DataFrame()
    patterns = extract_patterns(df_disabled)

    latest = find_latest_input()
    if not latest:
        print("[ERROR] No input CSV found")
        sys.exit(1)

    df = load_csv(latest)

    for col in (
        "vendor_code","vendor_name","vendor_country","asin","asin_display_name",
        "android_package_name","original_file_name","vendor_long_desc1",
        "vendor_short_desc","category_name","category_name_path",
        "vendor_creation_date_utc","vendor_trust_tier"
    ):
        if col not in df.columns:
            df[col] = ""

    scores, reasons, ages = [], [], []
    for _, row in df.iterrows():
        ages.append(get_vendor_age_months_from_row(row) or "")
        s, r = score_app(row, patterns)
        scores.append(s)
        reasons.append(r)

    df["app_fraud_score"] = scores
    df["app_reason"] = reasons
    df["vendor_age_months"] = ages

    vendor_map = aggregate_vendor(df)

    df["vendor_fraud_score"] = df["vendor_code"].map(lambda v: vendor_map[v]["vendor_fraud_score"])
    df["vendor_risk_label"] = df["vendor_code"].map(lambda v: vendor_map[v]["vendor_risk_label"])
    df["vendor_trigger_asin"] = df["vendor_code"].map(lambda v: vendor_map[v]["trigger_asin"])
    df["vendor_trigger_reasons"] = df["vendor_code"].map(lambda v: vendor_map[v]["trigger_reasons"])

    out_path = os.path.join(
        OUTPUT_DIR,
        f"Fraud_predictions_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    )
    out_cols = [
        "vendor_code",
        "vendor_name",
        "vendor_country",
        "asin",
        "asin_display_name",
        "category_name",
        "android_package_name",
        "original_file_name",
        "app_fraud_score",
        "app_reason",
        "vendor_age_months",
        "vendor_fraud_score",
        "vendor_risk_label",
        "vendor_trigger_asin",
        "vendor_trigger_reasons",
    ]

    df.to_csv(out_path, index=False, columns=out_cols)
    print("✔ Fraud_detection_done:", out_path)


if __name__ == "__main__":
    print("Fraud_detection_started...")
    main()
