# ========= Fraud_detection =========
# Core imports, config, normalization, leet decoding, helpers

# This is the clean foundation layer

#!/usr/bin/env python3

"""
Fraud_detection_Full
Author: Madhu
Architecture:
1. Copycat  (hard priority)
2. Piracy detection
3. Structural risk
4. App score resolution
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

# ----------------- PATHS & FILES -----------------
DISABLED_FILE = "disabled_vendors.csv"
INPUT_DIR = "input"
OUTPUT_DIR = "output"

# ----------------- SCORING THRESHOLDS -----------------
SCORE_THRESH_HIGH = 70
SCORE_THRESH_MED = 40

LOW_THRESHOLD = 40
CLUSTER_PENALTY_VALUE = 10
CLUSTER_MIN_APPS = 3

# ----------------- LEET MAP (GLOBAL) -----------------
LEET_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    "+": "t"
})

# ----------------- NORMALIZATION HELPERS -----------------
@lru_cache(maxsize=16384)
def normalize_text(s: str) -> str:
    """
    Aggressive normalize:
    - unicode normalize
    - lowercase
    - leet decode
    - strip non-alphanum
    """
    if not s:
        return ""
    s = unicodedata.normalize("NFKD", str(s).lower())
    s = s.translate(LEET_MAP)
    return re.sub(r"[^a-z0-9]+", "", s)


@lru_cache(maxsize=16384)
def normalize_words(s: str) -> str:
    """
    Word-preserving normalize:
    - keeps spaces
    - leet decoded
    """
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


# ----------------- DATE / AGE HELPERS -----------------
@lru_cache(maxsize=4096)
def _parse_date_safe(s: str):
    if not s:
        raise ValueError("empty date")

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

    raise ValueError("unparsable date")


def get_vendor_age_months(row) -> int | None:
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


# ----------------- COUNTRY HELPERS -----------------
_COUNTRY_PENALTY_MAP = {
    "GERMANY": 20,
    "SPAIN": 20,
    "VIETNAM": 20,
    "ALBANIA": 20,
    "CROATIA": 20,
    "ITALY": 12,
    "TURKEY": 12,
    "INDIA": 12,
    "INDONESIA": 12,
    "FRANCE": 6,
    "BRAZIL": 6,
    "POLAND": 6,
    "PHILIPPINES": 6,
}

def get_country_penalty(country: str) -> int:
    return _COUNTRY_PENALTY_MAP.get(str(country).upper(), 10)


def is_pk_country(country: str) -> bool:
    return str(country).upper() in ("PK", "PAKISTAN")


# ----------------- I/O HELPERS -----------------
def load_csv(path: str) -> pd.DataFrame:
    return pd.read_csv(path, dtype=str, keep_default_na=False)


def find_latest_input() -> str | None:
    files = glob.glob(os.path.join(INPUT_DIR, "*.csv"))
    return max(files, key=os.path.getmtime) if files else None

# COPYCAT , FIELD-MERGED, LEET-AWARE
# ----------------- COPYCAT KEYWORDS -----------------

LEVEL1_KEYWORDS = {
    # games (hard IP)
    "roblox","minecraft","freefire","brawlstars","geometrydash","subwaysurfers",
    "fallguys","pokemon","pubg","fifa","fnaf","amongus",
    "clashofclans","clashroyale","homescapes","gardenscapes",
    "hillclimb","angrybirds","templerun","cuttherope","gacha",
    "dragoncity","dragonvale","simcity","simpsons","sprunki",
    "simsfreeplay","candycrush","subnautica","robocraft",

    # brands / media
    "disney","youtube","spotify","tiktok","netflix",
    "peacock","paramount","plutotv","roku",
}


LEVEL2_KEYWORDS = {
    # weaker / generic but still copycat
    "ragdoll",
    "avatar",
    "sonic",
    "talkingtom",
    "stumble",
}
# ----------------- COPYCAT FAMILIES -----------------
COPYCAT_FAMILIES = {

    # ---------------- ROBLOX ----------------
    "roblox": {
        "tokens": {"roblox", "rblx"},
        "context": {"obby", "adoptme", "bedwars", "brookhaven", "arsenal", "tycoon"},
        "label": "copycat:roblox",
    },

    "roblox_family:obby_escape": {
        "tokens": {"obby","brookhaven","barry"},
        "context": {"escape", "parkour", "run","bedwars"},
        "min_hits": 1,
        "label": "copycat:roblox_family",
    },

    # ---------------- PLANTS VS ZOMBIES ----------------
    "plantsvszombies": {
        "tokens": {"plants", "zombies", "pvz","pvz2", "plantvszombie", "plantvszombies","pvsz","pvsz2"},
        "context": {"plant", "zombie", "undead"},
        "min_hits": 1,
        "label": "copycat:plantsvszombies",
    },

    # ---------------- RETRO BOWL ----------------
    "retro_bowl": {
        "tokens": {"retro", "bowl"},
        "context": {"football", "touchdown", "nfl"},
        "min_hits": 2,
        "label": "copycat:retro_bowl",
    },

    "baseball9": {
        "phrases": {"baseball 9", "baseball nine"},
        "label": "copycat:baseball9",
    },

    # ---------------- TALKING TOM ----------------
    "talking_tom": {
        "tokens": {"tom"},
        "context": {"cat", "talk", "pet", "virtual"},
        "min_hits": 1,
        "label": "copycat:talking_tom",
    },

    # ---------------- TOCA STYLE ----------------
    "toca": {
        "tokens": {"toca", "tocaboca"},
        "label": "copycat:toca",
    },

    "toca_style_world": {
        "tokens": {"toca", "tocaboca"},
        "context": {"life", "world", "town", "home", "kids", "city", "dollhouse"},
        "min_hits": 1,
        "label": "copycat:toca_style_world",
    },

    # ---------------- FNAF ----------------
    "fnaf": {
        "tokens": {"fnaf", "freddy", "fazbear", "fivenights"},
        "min_hits": 1,
        "label": "copycat:fnaf",
    },

    # ---------------- AMONG US ----------------
    "amongus": {
        "tokens": {"amongus"},
        "context": {"among", "impostor", "crewmate", "sus"},
        "min_hits": 1,
        "label": "copycat:amongus",
    },

    # ---------------- MELON PLAYGROUND ----------------
    "melon_playground": {
        "tokens": {"melon"},
        "context": {"playground", "ragdoll", "sandbox", "physics"},
        "min_hits": 1,
        "label": "copycat:melon_playground",
    },

    # ---------------- MINECRAFT ----------------
    "minecraft:block_craft": {
        "tokens": {"minecraft"},
        "context": {
            "block","blocky","blockcraft","craft","crafting",
            "build","builder","pixel","voxel","world","survival"
        },
        "min_hits": 1,
        "label": "copycat:minecraft:block_craft",
    },

    # ---------------- FREE FIRE ----------------
    "freefire": {
        "tokens": {"freefire"},
        "context": {"ffbgmi", "battlegrounds"},
        "min_hits": 1,
        "label": "copycat:freefire",
    },

    # ---------------- PK XD ----------------
    "pkxd": {
        "tokens": {"pkxd"},
        "label": "copycat:pkxd",
    },

    # ---------------- GACHA ----------------
    "gachalife": {
        "tokens": {"gachalife"},
        "context": {"gacha"},
        "min_hits": 1,
        "label": "copycat:gachalife",
    },

    # ---------------- BRAWL STARS ----------------
    "brawlstars": {
        "tokens": {"brawlstars"},
        "context": {"brawl"},
        "min_hits": 1,
        "label": "copycat:brawlstars",
    },

    # ---------------- AVATAR WORLD ----------------
    "avatar_world": {
        "tokens": {"avatar"},
        "context": {"world", "life", "town", "roleplay"},
        "min_hits": 1,
        "label": "copycat:avatar_world",
    },

    # ---------------- STUMBLE GUYS ----------------
    "stumbleguys": {
        "tokens": {"stumbleguys"},
        "context": {"stumble", "fall", "race", "knockout"},
        "min_hits": 1,
        "label": "copycat:stumbleguys",
    },

    # ---------------- SONIC ----------------
    "sonic": {
        "tokens": {"sonic"},
        "context": {"hedgehog", "dash", "rings"},
        "min_hits": 1,
        "label": "copycat:sonic",
    },

    # ---------------- RAGDOLL ----------------
    "ragdoll_generic": {
        "tokens": {"ragdoll"},
        "context": {"sandbox", "physics"},
        "min_hits": 1,
        "label": "copycat:ragdoll",
    },

    # ---------------- GEOMETRY DASH ----------------
    "geometrydash": {
        "tokens": {"geometry", "dash"},
        "min_hits": 2,
        "label": "copycat:geometrydash",
    },

    # ---------------- SUBWAY SURFERS ----------------
    "subwaysurfers": {
        "tokens": {"subway", "surfers"},
        "context": {"surfer", "surf", "runner", "run"},
        "min_hits": 2,
        "label": "copycat:subwaysurfers",
    },
}

# ----------------- HORROR FAMILIES V2 -----------------
COPYCAT_FAMILIES.update({

    "horror:yellowbaby": {
        "phrases": {
            "babyinyellow","baby in yellow","yellow baby","spooky baby",
            "scary baby","monster baby","pink baby","babysitter horror",
            "baby escape","baby chapter","baby house"
        },
        "label": "copycat:horror:yellowbaby",
    },

    "horror:labubu": {
        "tokens": {"labubu"},
        "label": "copycat:horror:labubu",
    },

    "horror:helloneighbor": {
        "tokens": {"hello","neighbor","secretneighbor","helloengineer"},
        "min_hits": 2, "label": "copycat:horror:helloneighbor",
    },

    "horror:granny": {
        "tokens": {"granny","grandma","escape","chapter"},
        "min_hits": 2, "label": "copycat:horror:granny",
    },

    "horror:poppyplaytime": {
        "tokens": {
            "poppy","poppyplaytime","huggy","wuggy",
            "projectplaytime","boxyboo"
        },
        "min_hits": 2, "label": "copycat:horror:poppyplaytime",
    },

    "horror:icescream": {
        "phrases": {"ice scream","ice-scream","ice_scream","icescream"},
        "label": "copycat:horror:icescream",
    },

    "horror:baldi": {
        "tokens": {"baldi","basics","education","horror"},
        "min_hits": 2, "label": "copycat:horror:baldi",
    },

    "horror:amanda": {
        "tokens": {"amanda","adventure","adventurer"},
        "min_hits": 2, "label": "copycat:horror:amanda",
    },

    "horror:sirenhead": {
        "tokens": {"siren","head","sirenhead"},
        "min_hits": 2, "label": "copycat:horror:sirenhead",
    },

    "horror:scp": {
        "tokens": {"scp","containment","breach","scp073"},
        "min_hits": 2, "label": "copycat:horror:scp",
    },

    "horror:backrooms": {
    "tokens": {"backrooms","level0","level1","liminal","noclip"},
    "min_hits": 2,
    "label": "copycat:horror:backrooms",
}

})


def copycat_check_clean(row):
    """
    Copycat V8.1
    - Field-aware
    - Level-1 hard brands untouched
    - Level-2 requires second signal
    - Family requires game context
    - Vendor-only hits annotated
    """

    FIELDS = {
        "title": row.get("asin_display_name", ""),
        "pkg": row.get("android_package_name", ""),
        "file": row.get("original_file_name", ""),
        "vendor": row.get("vendor_name", ""),
    }

    category = (row.get("category_name_path", "") or "").lower()

    def family_allowed():
        # HARD RULE: Games category → families always allowed
        if "game" in category:
            return True

        # fallback for mis-categorized games
        GAME_CONTEXT_WORDS = {
            "game","games","play","player","run","escape",
            "craft","crafting","world","survival","obby"
        }
        text = " ".join(FIELDS.values()).lower()
        return any(w in text for w in GAME_CONTEXT_WORDS)

    allow_families = family_allowed()
    hits = []



    # -------- LEVEL 1 (HARD BRANDS) --------
    for kw in LEVEL1_KEYWORDS:
        kw_norm = normalize_text(kw)
        for field, val in FIELDS.items():
            if kw_norm and kw_norm in normalize_text(val):
                hits.append(f"copycat:{kw}:{field}")

    # -------- LEVEL 2 (WEAK BRANDS) --------
    for kw in LEVEL2_KEYWORDS:
        kw_norm = normalize_text(kw)
        matched_fields = {
            field for field, val in FIELDS.items()
            if kw_norm and kw_norm in normalize_text(val)
        }

        if not matched_fields:
            continue

        # suppress vendor-only Level-2
        if matched_fields == {"vendor"}:
            continue

        # require second signal
        if allow_families or len(matched_fields) > 1:
            for f in matched_fields:
                hits.append(f"copycat:{kw}:{f}")

    # -------- FAMILY PHRASES --------
    for fam in COPYCAT_FAMILIES.values():
        for phrase in fam.get("phrases", []):
            ph_norm = normalize_text(phrase)
            for field, val in FIELDS.items():
                if ph_norm and ph_norm in normalize_text(val):
                    if allow_families:
                        hits.append(f"{fam['label']}:{field}")


    # -------- FAMILY TOKENS --------
    # -------- FAMILY TOKENS (ANCHOR + CONTEXT) --------
    for fam in COPYCAT_FAMILIES.values():
        anchors = fam.get("tokens", set())      # IP anchors (mandatory)
        context = fam.get("context", set())     # style / generic words (optional)
        min_hits = fam.get("min_hits", 1)

        anchor_hits = set()
        context_hits = set()

        for field, val in FIELDS.items():
            norm_val = normalize_text(val)

            # Anchor detection (MANDATORY)
            for a in anchors:
                if normalize_text(a) in norm_val:
                    anchor_hits.add(a)

            # Context detection (OPTIONAL)
            for c in context:
                if normalize_text(c) in norm_val:
                    context_hits.add(c)

        # Decision rule:
        # 1) At least one anchor hit
        # 2) min_hits satisfied
        # 3) Families allowed (game category or fallback)
        if anchor_hits and len(anchor_hits) >= min_hits and allow_families:
            hits.append(fam["label"])


    if not hits:
        return 0, None

    # Deduplicate, keep all explanations
    hits = sorted(set(hits))

    return 95, ",".join(hits)


# PIRACY DETECTION (IPTV + STREAMING)
# --------------------------------------------------
# ✔ Known IPTV brands = FORCE HIGH
# ✔ Brand-identifying fields ONLY for known-IPTV
# ✔ Category guard preserved
# ✔ Field-weighted streaming logic preserved

# ----------------- IPTV HELPERS -----------------

KNOWN_IPTV_BRANDS = {
    "ibo player",
    "iboplayer",
    "tivimate",
    "smarters",
    "xciptv",
    "ottplayer",
}

def has_known_iptv_brand(text):
    if not text:
        return False
    text_norm = normalize_text(text)
    for b in KNOWN_IPTV_BRANDS:
        if normalize_text(b) in text_norm:
            return True
    return False


def has_hard_iptv(text):
    if not text:
        return False
    return any(x in text for x in (
        "m3u","m3u8","xtream","epg","vod",
        "portal.php","tvportal","stalkerportal","ministra"
    ))


def is_non_video_category(cat):
    if not cat:
        return False
    cat = cat.lower()
    NON_VIDEO = (
        "tools","utility","utilities","personalization","wallpaper",
        "launcher","productivity","weather","fitness","health",
        "education","kids","kids & family","finance","shopping",
        "business","music","radio","podcast","news"
    )
    return any(x in cat for x in NON_VIDEO)


# ----------------- UNIFIED PIRACY ENGINE -----------------

_RE_M3U = re.compile(r"\.m3u8?\b|\bm3u8?\b", re.I)
_RE_XTREAM = re.compile(r"\bxtream\b|xtream[-_]code", re.I)
_RE_PORTAL = re.compile(r"\bportal\b|portal\.php", re.I)
_RE_PLAYLIST = re.compile(r"\bplaylist\b", re.I)
_RE_URLAPI = re.compile(r"\b(epg|vod|stream\.php|api/login|/api/)\b", re.I)

_STREAMING_BRANDS = {
    "nba","tnt","espn","bein","skysports","sonyten","starsports",
    "ipl","laliga","premierleague","championsleague","epl",
    "bundesliga","ufc","f1","nfl","nhl"
}

_STREAMING_CORE = {
    "live","tv","stream","streaming","watch","hd","demand",
    "ondemand","show","shows","movie","movies"
}

_WEAK_TOKENS = {"sports","highlights","replay","replays","match"}

_FIELD_WEIGHTS = {
    "pkg": 3.0,
    "title": 2.0,
    "short": 1.5,
    "long": 1.2,
    "vendor": 1.8,
    "cat": 1.0
}


def detect_piracy(row):
    """
    Returns:
      (True, type_str, score_int, matched_tokens)
      OR
      (False, None, 0, [])
    """

    title = (row.get("asin_display_name","") or "").lower()
    short = (row.get("vendor_short_desc","") or "").lower()
    longd = (row.get("vendor_long_desc1","") or "").lower()
    pkg = (row.get("android_package_name","") or "").lower()
    cat = (row.get("category_name_path","") or "").lower()
    vendor = (row.get("vendor_name","") or "").lower()

    # --- FORCE HIGH: known IPTV brands (brand-identifying fields only) ---
    brand_text = " ".join((title, pkg, vendor))
    if has_known_iptv_brand(brand_text):
        return True, "iptv", 95, ["known_iptv_brand"]

    raw_text = " ".join((title, short, longd, pkg, cat, vendor))

    # --- CATEGORY GUARD ---
    if is_non_video_category(cat) and not has_hard_iptv(raw_text):
        return False, None, 0, []

    # --- HARD IPTV SUBSTRINGS ---
    iptv_hits = set()
    for sub in (
        "iptv","iptvpro","iboplayer","iboplayerpro","iboplay",
        "m3u","m3u8","xtream","xstream","stbemu","smarters",
        "tivimate","ottplayer","tvportal","portal.php",
        "stalkerportal","ministra","flussonic","xmltv"
    ):
        if sub in raw_text:
            iptv_hits.add(sub)

    url_hits = []
    if _RE_M3U.search(raw_text): url_hits.append("m3u")
    if _RE_XTREAM.search(raw_text): url_hits.append("xtream")
    if _RE_PORTAL.search(raw_text): url_hits.append("portal")
    if _RE_PLAYLIST.search(raw_text): url_hits.append("playlist")
    if _RE_URLAPI.search(raw_text): url_hits.append("url_api")

    if iptv_hits or url_hits:
        return True, "iptv", 95, sorted(set(iptv_hits) | set(url_hits))

    # --- SAFE CONTEXT ---
    SAFE_CONTEXT = {
        "remote","remote-control","remotecontrol","tv-remote",
        "wallpaper","wallpapers","personalization","camera",
        "photo","editor","slideshow","weather","fitness",
        "health","home","smarthome","automation","tools",
        "utility","utilities","ringtones","ringtone"
    }

    if any(k in raw_text for k in SAFE_CONTEXT):
        return False, None, 0, []

    # --- STREAMING SCORING ---
    fields = {
        "pkg": pkg,
        "title": title,
        "short": short,
        "long": longd,
        "vendor": vendor,
        "cat": cat
    }

    score = 0.0
    matched = []

    for b in _STREAMING_BRANDS:
        for fname, ftext in fields.items():
            if re.search(r"\b" + re.escape(b) + r"\b", ftext):
                score += 20 * _FIELD_WEIGHTS.get(fname, 1.0)
                matched.append(f"{b}:{fname}")
                break

    for t in _STREAMING_CORE:
        for fname, ftext in fields.items():
            if re.search(r"\b" + re.escape(t) + r"\b", ftext):
                score += 10 * _FIELD_WEIGHTS.get(fname, 1.0)
                matched.append(f"{t}:{fname}")
                break

    for w in _WEAK_TOKENS:
        for fname, ftext in fields.items():
            if re.search(r"\b" + re.escape(w) + r"\b", ftext):
                score += 4 * _FIELD_WEIGHTS.get(fname, 1.0)
                matched.append(f"{w}:{fname}")
                break

    if "game" in cat or "games" in cat:
        score = max(score - 10, 0)

    if score >= 50 and any(v in raw_text for v in ("video","movie","movies","watch","tv","stream")):
        return True, "streaming", 92, matched

    return False, None, 0, []

# STRUCTURAL RISK ENGINE + AUTO-LEARNING
# -------------------------------------------------
# ✔ Vendor synthetics
# ✔ Package entropy / randomness
# ✔ Prefix mismatch
# ✔ Country risk
# ✔ Vendor age penalties
# ✔ Auto-learned patterns from disabled vendors

# ----------------- STRUCTURAL HELPERS -----------------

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
    random_segs = []
    numeric_segs = []
    entropy_map = {}

    for s in segs:
        e = segment_entropy(s)
        entropy_map[s] = e
        if e > 2.8 or not any(v in s for v in "aeiou"):
            random_segs.append(s)
        if s.isdigit():
            numeric_segs.append(s)

    return {
        "random": random_segs,
        "numeric": numeric_segs,
        "entropy": entropy_map
    }


def vowel_ratio(s):
    s = re.sub(r"[^a-z]", "", str(s).lower())
    return sum(c in "aeiou" for c in s) / len(s) if s else 0.0


def consonant_run_ratio(s):
    s = re.sub(r"[^a-z]", "", str(s).lower())
    runs = re.findall(r"[bcdfghjklmnpqrstvwxyz]+", s)
    return max((len(r) for r in runs), default=0) / len(s) if s else 0.0


_COUNTRY_PENALTY_MAP = {
    "GERMANY": 20, "SPAIN": 20, "VIETNAM": 20, "ALBANIA": 20, "CROATIA": 20,
    "ITALY": 12, "TURKEY": 12, "INDIA": 12, "INDONESIA": 12,
    "FRANCE": 6, "BRAZIL": 6, "POLAND": 6, "PHILIPPINES": 6
}


def get_country_penalty(country):
    return _COUNTRY_PENALTY_MAP.get(str(country).upper(), 10)


def pk_safe(country):
    return str(country).upper() in ("PK", "PAKISTAN")


# ----------------- AUTO-LEARNING FROM DISABLED VENDORS -----------------

def extract_patterns(df):
    """
    Learns:
      - Common package prefixes
      - Synthetic vendor tokens
      - Repeated n-grams in titles
    """
    PAT = {
        "prefixes": set(),
        "vendor_sigs": [],
        "ngrams": set()
    }

    if df is None or len(df) == 0:
        return PAT

    prefix_counter = Counter()
    vendor_counter = Counter()
    ngram_counter = Counter()

    for _, r in df.iterrows():
        vendor = tokenize_words(r.get("vendor_name", ""))
        title = tokenize_words(r.get("asin_display_name", ""))
        pkg = r.get("android_package_name", "") or ""

        if "." in pkg:
            prefix = pkg.split(".")[1]
            prefix_counter[prefix] += 1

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
            vr = vowel_ratio(v)
            cr = consonant_run_ratio(v)
            if vr < 0.30 or cr > 0.40:
                PAT["vendor_sigs"].append(
                    re.compile(r"\b" + re.escape(v) + r"\b", re.I)
                )

    for ng, c in ngram_counter.items():
        if c >= 4:
            PAT["ngrams"].add(ng)

    return PAT


# ----------------- STRUCTURAL SCORING -----------------

def structural_v2(row, patterns, is_pk):
    vendor = row.get("vendor_name", "") or ""
    pkg = row.get("android_package_name", "") or ""
    title = row.get("asin_display_name", "") or ""

    score = 0
    reasons = []

    vr = vowel_ratio(vendor)
    cr = consonant_run_ratio(vendor)
    longest = max((len(t) for t in tokenize_words(vendor)), default=0)

    # Vendor synthetic name
    if not is_pk:
        if (vr < 0.30 and cr > 0.40) or longest >= 12:
            score += 20
            reasons.append("vendor_synthetic")

    # Package prefix mismatch
    prefix = pkg.split(".")[1] if "." in pkg else pkg
    if prefix:
        overlap = len(set(tokenize_words(prefix)) & set(tokenize_words(vendor)))
        if overlap == 0:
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

    # Country risk
    if not is_pk:
        score += get_country_penalty(row.get("vendor_country", ""))
        reasons.append("country_risk")

    # Vendor age penalties
    age_months = get_vendor_age_months(row)
    if age_months is not None:
        if age_months < 3:
            score += 15
            reasons.append("vendor_age_0_3m")
        elif age_months < 6:
            score += 10
            reasons.append("vendor_age_3_6m")
        elif age_months < 12:
            score += 5
            reasons.append("vendor_age_6_12m")

    # Auto-learned patterns
    learned = []

    if prefix and prefix in patterns.get("prefixes", set()):
        learned.append("prefix")

    for sig in patterns.get("vendor_sigs", []):
        if sig.search(vendor):
            learned.append("vendor")

    title_words = " ".join(tokenize_words(title))
    for ng in patterns.get("ngrams", set()):
        if ng in title_words:
            learned.append("ngram")

    return min(score, 100), reasons, learned
# CORE APP SCORING PIPELINE
# -------------------------------------------------
# Execution priority:
# 1) Copycat (short-circuit)
# 2) Piracy detection
# 3) Structural risk (fallback)

def score_app(row, patterns):
    """
    Returns:
      (app_fraud_score:int, app_reason:str)
    """

    # -------- Normalize primary fields --------
    vendor = row.get("vendor_name", "") or ""
    title = row.get("asin_display_name", "") or ""
    pkg = row.get("android_package_name", "") or ""
    orig_file = row.get("original_file_name", "") or ""
    country = row.get("vendor_country", "") or ""

    # -------- Copycat V6 (highest priority) --------
    # NOTE: Copycat V6 internally merges + normalizes:
    # vendor_name, asin_display_name, android_package_name, original_file_name
    cc_score, cc_reason = copycat_check_clean(row)

    if cc_score and cc_reason:
        return min(cc_score, 100), cc_reason

    # -------- Piracy Detection --------
    piracy_hit, ptype, pscore, matched = detect_piracy(row)
    if piracy_hit:
        if matched:
            return pscore, f"domain:piracy_{ptype}({','.join(matched)})"
        return pscore, f"domain:piracy_{ptype}"

    # -------- Structural Risk (fallback) --------
    is_pk = pk_safe(country)
    s_score, s_reasons, learned = structural_v2(row, patterns, is_pk)

    parts = []
    if s_reasons:
        parts.append("struct:" + ",".join(s_reasons))
    if learned:
        parts.append("learned:" + ",".join(learned))

    if not parts:
        parts.append("no_copycat")

    return min(s_score, 100), " | ".join(parts)
# --------------------------------------------------
# VENDOR AGGREGATION + CLUSTER LOGIC + TRUST OVERRIDES
# --------------------------------------------------

def aggregate_vendor(df):
    """
    Aggregates app-level scores to vendor-level decisions.
    Applies:
      - Copycat aggregation
      - Cluster age penalty
      - Piracy vendor clustering
      - Gold / Platinum trust overrides
    """

    out = {}

    for vendor_code, sub in df.groupby("vendor_code"):
        # ---- Highest-risk app drives vendor ----
        top = sub.sort_values("app_fraud_score", ascending=False).iloc[0]
        top_score = float(top["app_fraud_score"])
        top_reason = str(top["app_reason"] or "")
        trigger_asin = top.get("asin", "")

        # ---- Vendor age ----
        age_vals = [
            x for x in sub.get("vendor_age_months", [])
            if pd.notna(x) and str(x).strip() != ""
        ]
        vendor_age_months = int(age_vals[0]) if age_vals else None

        # ---- Collect copycat families ----
        copycats = set()
        for r in sub["app_reason"]:
            hits = re.findall(
                r"copycat:([a-z0-9_]+(?::[a-z0-9_]+)?)",
                str(r).lower()
            )
            for h in hits:
                copycats.add(h)

        vendor_copycat = (
            "copycat:" + ",".join(sorted(copycats))
            if copycats else "no_copycat"
        )

        # ---- Carry structural / learned context ----
        rest = []
        if "struct:" in top_reason:
            m = re.findall(r"struct:([^|]+)", top_reason)
            if m:
                rest.append("struct:" + m[0])
        if "learned:" in top_reason:
            m = re.findall(r"learned:([^|]+)", top_reason)
            if m:
                rest.append("learned:" + m[0])

        vendor_reason = vendor_copycat
        if rest:
            vendor_reason += " | " + " | ".join(rest)

        # ---- Cluster age penalty (low-struct apps) ----
        cluster_penalty = 0
        low_struct_count = 0

        for _, r in sub.iterrows():
            try:
                score = float(r.get("app_fraud_score", 0))
            except Exception:
                score = 0
            has_struct = "struct:" in str(r.get("app_reason", ""))
            if score < LOW_THRESHOLD and has_struct:
                low_struct_count += 1

        if (
            vendor_age_months is not None
            and vendor_age_months < 3
            and low_struct_count >= CLUSTER_MIN_APPS
        ):
            cluster_penalty = CLUSTER_PENALTY_VALUE
            vendor_reason += f" | vendor_cluster_age_penalty_{cluster_penalty}"

        # ---- Piracy vendor clustering ----
        iptv_count = 0
        streaming_count = 0

        for _, r in sub.iterrows():
            rr = str(r.get("app_reason", "")).lower()
            if "domain:piracy_iptv" in rr:
                iptv_count += 1
            if "domain:piracy_streaming" in rr:
                streaming_count += 1

        base_vendor_score = top_score

        if iptv_count >= 2:
            vendor_reason += f" | vendor_multiple_iptv_apps_{iptv_count}"
            base_vendor_score = max(base_vendor_score, 95.0)

        if streaming_count >= 3:
            vendor_reason += f" | vendor_multiple_streaming_apps_{streaming_count}"
            base_vendor_score = max(base_vendor_score, 92.0)

        # ---- Final vendor score ----
        final_vendor_score = min(base_vendor_score + cluster_penalty, 100.0)

        label = (
            "HIGH" if final_vendor_score >= SCORE_THRESH_HIGH
            else "MEDIUM" if final_vendor_score >= SCORE_THRESH_MED
            else "LOW"
        )

        # ---- GOLD / PLATINUM OVERRIDE (golden rule) ----
        tier = str(top.get("vendor_trust_tier", "")).lower()

        if "gold" in tier:
            final_vendor_score = 25.0
            label = "LOW"
            vendor_reason += " | trusted_vendor_gold_override"

        elif "platinum" in tier:
            final_vendor_score = 15.0
            label = "LOW"
            vendor_reason += " | trusted_vendor_platinum_override"

        out[vendor_code] = {
            "vendor_fraud_score": final_vendor_score,
            "vendor_risk_label": label,
            "trigger_asin": trigger_asin,
            "trigger_reasons": vendor_reason
        }

    return out
# ----------------------------------
# I/O HELPERS + MAIN SCORING PIPELINE
# ----------------------------------
def main():
    os.makedirs(INPUT_DIR, exist_ok=True)
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    # ---- Load disabled vendors (for auto-learning) ----
    if os.path.exists(DISABLED_FILE) and os.path.getsize(DISABLED_FILE) > 0:
        try:
            df_disabled = load_csv(DISABLED_FILE)
        except Exception:
            df_disabled = pd.DataFrame()
    else:
        df_disabled = pd.DataFrame()

    patterns = extract_patterns(df_disabled)

    # ---- Load latest input CSV ----
    latest = find_latest_input()
    if not latest:
        print("[ERROR] No input CSV found in input/")
        sys.exit(1)

    try:
        df = load_csv(latest)
    except Exception as e:
        print("[ERROR] Failed to load input CSV:", e)
        sys.exit(1)

    # ---- Required columns (auto-fill if missing) ----
    required_cols = [
        "vendor_code",
        "vendor_name",
        "vendor_country",
        "asin",
        "asin_display_name",
        "android_package_name",
        "original_file_name",
        "vendor_long_desc1",
        "vendor_short_desc",
        "category_name",
        "category_name_path",
        "disable_reason",
        "vendor_creation_date_utc",
        "vendor_trust_tier",
    ]

    for col in required_cols:
        if col not in df.columns:
            df[col] = ""

    # ---- App-level scoring ----
    app_scores = []
    app_reasons = []
    vendor_age_months_list = []

    for _, row in df.iterrows():
        age_months = get_vendor_age_months_from_row(row)
        vendor_age_months_list.append(age_months if age_months is not None else "")

        score, reason = score_app(row, patterns)
        app_scores.append(score)
        app_reasons.append(reason)

    df["app_fraud_score"] = app_scores
    df["app_reason"] = app_reasons
    df["vendor_age_months"] = vendor_age_months_list

    # ---- Vendor aggregation ----
    vendor_map = aggregate_vendor(df)

    df["vendor_fraud_score"] = df["vendor_code"].apply(
        lambda v: vendor_map.get(v, {}).get("vendor_fraud_score", 0.0)
    )
    df["vendor_risk_label"] = df["vendor_code"].apply(
        lambda v: vendor_map.get(v, {}).get("vendor_risk_label", "LOW")
    )
    df["vendor_trigger_asin"] = df["vendor_code"].apply(
        lambda v: vendor_map.get(v, {}).get("trigger_asin", "")
    )
    df["vendor_trigger_reasons"] = df["vendor_code"].apply(
        lambda v: vendor_map.get(v, {}).get("trigger_reasons", "")
    )

    # ---- Output columns ----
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

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = os.path.join(
        OUTPUT_DIR,
        f"fraud_predictions_{ts}.csv"
    )

    df.to_csv(out_path, index=False, columns=out_cols)

    print("\n✔ Fraud_detection_done written to:")
    print(out_path)
# -----------------------------------------------------
# ENTRYPOINT
# -----------------------------------------------------

if __name__ == "__main__":
    print("Fraud_detection_started...")
def get_vendor_age_months_from_row(row):
    return get_vendor_age_months(row)


if __name__ == "__main__":
    main()

