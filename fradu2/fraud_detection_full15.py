#!/usr/bin/env python3
"""
FD7_AGE_CLUSTER — V5 FINAL (All requested family upgrades + safety hardening)
Author: Madhu (integrated final)

Execution Flow:
1. Copycat detection (highest priority, short-circuit)
2. Piracy detection (guarded)
3. Structural risk scoring
4. App score resolution
5. Vendor aggregation
"""

import os
import sys
import re
import glob
import math
import datetime
from collections import Counter, defaultdict
import pandas as pd
from difflib import SequenceMatcher
import unicodedata
from functools import lru_cache
# ----------------- CONFIG -----------------
DISABLED_FILE = "disabled_vendors.csv"
INPUT_DIR = "input"
OUTPUT_DIR = "output"

SCORE_THRESH_HIGH = 70
SCORE_THRESH_MED = 40

LOW_THRESHOLD = 40
CLUSTER_PENALTY_VALUE = 10
CLUSTER_MIN_APPS = 3
# ----------------- BRAND AUTO-EXPANSION (unchanged behavior except removals) -----------------
GENERIC_WORDS = {
    "run","game","games","world","fun","play","free","lite","pro","kids","girl","boy",
    "studio","maker","editor","creator","escape","puzzle","quest","dress","dressup",
    "builder","sim","simulator","adventure","runner","master","mania","tap"
}

def expand_brand_root(root):
    out = {root}
    tokens = re.findall(r"[A-Za-z]+", root)
    SUF = ["life","world","dash","run","guys","clans","royale","fire","stars","birds"]
    for tok in tokens:
        tok = tok.lower()
        for s in SUF:
            if tok.endswith(s) and len(tok) > len(s)+2:
                base = tok[:-len(s)]
                if len(base) >= 4 and base not in GENERIC_WORDS:
                    out.add(base)
        if len(tok) >= 4 and tok not in GENERIC_WORDS:
            out.add(tok)
    return out


BASE_BRAND_ROOTS = [
    "amazon","amongus","avatarworld","avatar","candycrush","dazn","disney","fortnite","freefire",
    "gachalife","gameloft","geometrydash","kooapps","mojang","netflix","nickelodeon",
    "paramount","peacock","pkxd","plantsvszombies","playrix","plutotv","pokemon",
    "pubg","ragdoll","roku","roblox","scopely","sonic","spotify","stumbleguys","sprunki",
    "subwaysurfers","tiktok","toca","tocaboca","tripledot","tutotoons",
    "voodoo","warner","whatsapp","youtube","fifa","talkingtom","melongame","peopleplayground",
    "fallguys","stumble","freefire","pvz","pokemontcg","gacha"
]

# Remove too-generic entries
TO_REMOVE_FROM_BASE = {"pixel","stumble"}
BASE_BRAND_ROOTS = [r for r in BASE_BRAND_ROOTS if r not in TO_REMOVE_FROM_BASE]

# Expand brand roots
BRAND_ROOTS = set()
for r in BASE_BRAND_ROOTS:
    BRAND_ROOTS.update(expand_brand_root(r))
BRAND_ROOTS = sorted(BRAND_ROOTS)
# ----------------- NORMALIZATION -----------------
LEET_MAP = str.maketrans({
    "4":"a","@":"a","0":"o","1":"l","3":"e","5":"s","7":"t","$":"s","+":"t"
})

@lru_cache(maxsize=8192)
def normalize_text_advanced_cached(s):
    if not s:
        return ""
    s = unicodedata.normalize("NFKD", str(s).lower())
    s = s.translate(LEET_MAP)
    return re.sub(r"[^a-z0-9]+", "", s)

def normalize_text_advanced(s):
    return normalize_text_advanced_cached(s or "")


@lru_cache(maxsize=8192)
def leet_preserve_words_cached(s):
    if not s:
        return ""
    t = unicodedata.normalize("NFKD", str(s))
    t = t.translate(LEET_MAP)
    return re.sub(r"[^a-z0-9]+", " ", t.lower())

def leet_preserve_words(s):
    return leet_preserve_words_cached(s or "")


def similarity(a, b):
    return SequenceMatcher(None, a or "", b or "").ratio()


@lru_cache(maxsize=65536)
def tokenize_words_cached(s):
    return re.findall(r"[A-Za-z]+", str(s).lower()) if s else []

def tokenize_words(s):
    return tokenize_words_cached(s or "")


def norm_clean(s):
    return re.sub(r"\s+", " ", str(s)).strip() if s else ""
# ----------------- STRUCTURAL HELPERS -----------------
def segment_entropy(text):
    if not text:
        return 0
    freq = Counter(text)
    total = len(text)
    ent = 0.0
    for c in freq.values():
        p = c / total
        if p > 0:
            ent -= p * math.log2(p)
    return ent


def extract_struct(pkg):
    pkg = (pkg or "").lower().strip()
    if not pkg:
        return {"random":[], "numeric":[], "entropy":{}}
    segs = pkg.split(".")
    random = []
    numeric = []
    entropy = {}
    for s in segs:
        e = segment_entropy(s)
        entropy[s] = e
        if e > 2.8 or not any(v in s for v in "aeiou"):
            random.append(s)
        if s.isdigit():
            numeric.append(s)
    return {"random": random, "numeric": numeric, "entropy": entropy}


def vowel_ratio(s):
    s = re.sub(r"[^a-z]", "", str(s).lower())
    return sum(c in "aeiou" for c in s) / len(s) if s else 0


def consonant_run_ratio(s):
    s = re.sub(r"[^a-z]", "", str(s).lower())
    runs = re.findall(r"[bcdfghjklmnpqrstvwxyz]+", s)
    return max((len(r) for r in runs), default=0) / len(s) if s else 0


_COUNTRY_PENALTY_MAP = {
    "GERMANY":20,"SPAIN":20,"VIETNAM":20,"ALBANIA":20,"CROATIA":20,
    "ITALY":12,"TURKEY":12,"INDIA":12,"INDONESIA":12,
    "FRANCE":6,"BRAZIL":6,"POLAND":6,"PHILIPPINES":6
}

def get_country_penalty(c):
    return _COUNTRY_PENALTY_MAP.get(str(c).upper(), 10)


def pk_safe(c):
    return str(c).upper() in ("PK","PAKISTAN")
# ----------------- AUTO LEARNING -----------------
def extract_patterns(df):
    PAT = {"prefixes": set(), "vendor_sigs": [], "ngrams": set()}
    if df is None or len(df) == 0:
        return PAT
    pc = Counter()
    vc = Counter()
    nc = Counter()
    for _, r in df.iterrows():
        vendor = tokenize_words(r.get("vendor_name", ""))
        asin = tokenize_words(r.get("asin_display_name", ""))
        pkg = r.get("android_package_name", "") or ""
        pref = pkg.split(".")[1] if "." in pkg else pkg
        if pref:
            pc[pref] += 1
        for t in vendor:
            vc[t] += 1
        for n in (2, 3):
            for i in range(len(asin) - n + 1):
                nc[" ".join(asin[i:i+n])] += 1
    for p, c in pc.items():
        if c >= 3:
            PAT["prefixes"].add(p)
    for v, c in vc.items():
        if c >= 4:
            vr = vowel_ratio(v)
            cr = consonant_run_ratio(v)
            if vr < 0.30 or cr > 0.40:
                PAT["vendor_sigs"].append(re.compile(r"\b" + re.escape(v) + r"\b", re.I))
    for ng, c in nc.items():
        if c >= 4:
            PAT["ngrams"].add(ng)
    return PAT


# ----------------- DATE PARSING & AGE HELPERS -----------------
@lru_cache(maxsize=4096)
def _parse_date_safe_cached(s):
    if not s or str(s).strip() == "":
        raise ValueError("empty")
    s = str(s).strip()
    try:
        return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except Exception:
        pass
    fmts = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d",
        "%d/%m/%Y %H:%M",
        "%m/%d/%Y %H:%M",
        "%m/%d/%Y",
    ]
    for f in fmts:
        try:
            return datetime.datetime.strptime(s, f)
        except Exception:
            continue
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        return datetime.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    raise ValueError("unparsable")


def _parse_date_safe(s):
    return _parse_date_safe_cached(s)


@lru_cache(maxsize=4096)
def get_vendor_age_months_from_date_str(s):
    if not s or str(s).strip() == "":
        return None
    try:
        created_dt = _parse_date_safe(s)
        now = datetime.datetime.utcnow()
        age_days = (now - created_dt).days
        return max(0, age_days // 30)
    except Exception:
        return None


def get_vendor_age_months_from_row(row):
    return get_vendor_age_months_from_date_str(
        row.get("vendor_creation_date_utc", "") or row.get("vendor_creation_date", "")
    )
# ----------------- STRUCTURAL V2 -----------------
def structural_v2(row, patterns, is_pk):
    vendor = row.get("vendor_name", "") or ""
    pkg = row.get("android_package_name", "") or ""
    asin = row.get("asin_display_name", "") or ""

    score = 0
    reasons = []

    vr = vowel_ratio(vendor)
    cr = consonant_run_ratio(vendor)
    longest = max((len(t) for t in tokenize_words(vendor)), default=0)

    if not is_pk:
        if (vr < 0.30 and cr > 0.40) or longest >= 12:
            score += 20
            reasons.append("vendor_synthetic")

    pref = (pkg.split(".")[1] if "." in pkg else pkg)
    if pref:
        pref_overlap = len(set(tokenize_words(pref)) & set(tokenize_words(vendor)))
        if pref_overlap == 0:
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
    else:
        if score > 10:
            score += 2

    age_months = get_vendor_age_months_from_row(row)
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

    learned = []
    if pref and pref in patterns.get("prefixes", set()):
        learned.append("prefix")
    for sig in patterns.get("vendor_sigs", []):
        try:
            if sig.search(vendor):
                learned.append("vendor")
        except Exception:
            pass
    tlower = " ".join(tokenize_words(asin))
    for ng in patterns.get("ngrams", set()):
        if ng in tlower:
            learned.append("ngram")

    return score, reasons, learned
# ----------------- COPYCAT V5 (LEVEL1/2/3 + LEET SAFETY + SUBREASONS) -----------------

LEVEL1_STRONG = {
    "roblox","minecraft","freefire","free_fire","brawlstars","geometrydash",
    "subwaysurfers","tocaboca","pkxd","stumbleguys","fallguys",
    "avatarworld","pokemon","plantsvszombies","gachalife","sprunki",
    "melongame","peopleplayground","pokemontcg","fifa","pubg","pubgmobile",
}

LEVEL2_MEDIUM = {
    "gacha","ragdoll","avatar","stumble","sonic","talkingtom"
}

LEVEL3_BLOCKED = {
    "amazon","netflix","youtube","tiktok","spotify","disney","peacock",
    "paramount","plutotv","dazn","warner","roku","kooapps","voodoo",
    "tripledot","gameloft","playrix","nickelodeon","scopely","fifa"
}

SAFE_CONTEXT_COPYCAT = {
    "wallpaper","wallpapers","theme","launcher","guide","tips",
    "editor","photo","camera","icon","icons","keyboard",
    "remote","remote-control","remotecontrol","utility","utilities","tool","tools",
    "ringtones","ringtone","download","converter"
}

GAME_INTENT = {
    "game","games","play","playing","simulator","simulation","adventure","run","running",
    "battle","survival","world","roleplay","rpg","parkour"
}

LEGIT_WHITELIST_TOKENS = {
    "miga": "miga",
    "i am security": "i_am_security",
    "i am cat": "i_am_cat"
}

_LEVEL1_NORMALIZED = []
for r in LEVEL1_STRONG:
    nr = normalize_text_advanced(r)
    if nr:
        _LEVEL1_NORMALIZED.append((r, nr))

_LEVEL1_BUCKETS = defaultdict(list)
for orig, norm in _LEVEL1_NORMALIZED:
    if norm:
        _LEVEL1_BUCKETS[norm[0]].append((orig, norm))


def _has_game_intent(fields, raw_lower):
    if "game" in fields.get("cat", "") or "games" in fields.get("cat", ""):
        return True
    for g in GAME_INTENT:
        if g in raw_lower:
            return True
    for k in ("title","short","long","vendor"):
        v = fields.get(k,"") or ""
        if any(re.search(r"\b" + re.escape(tok) + r"\b", v)
               for tok in ("game","play","simulator","adventure","battle","survival")):
            return True
    return False


def copycat_check_v5(vendor, pkg, asin, fields):
    lp_vendor = leet_preserve_words(vendor or "")
    lp_pkg = leet_preserve_words(pkg or "")
    lp_asin = leet_preserve_words(asin or "")
    raw = f"{lp_vendor} {lp_pkg} {lp_asin}".strip()
    raw_lower = raw.lower()
    toks = set(re.findall(r"[a-z0-9]+", raw))

    has_safe_context = any(k in raw_lower for k in SAFE_CONTEXT_COPYCAT)

    # LEGIT WHITELISTS
    if any(raw_lower.startswith(x) or (" " + x + " ") in (" " + raw_lower + " ")
           for x in ("miga town","miga world","miga ")):
        return 0, "copycat:legit_whitelist:miga"

    if raw_lower.startswith("i am security") or raw_lower.startswith("i am cat"):
        return 0, "copycat:legit_whitelist:i_am"

    clean_vendor = normalize_text_advanced(vendor or "")
    clean_pkg = normalize_text_advanced(pkg or "")
    clean_asin = normalize_text_advanced(asin or "")
    seen_chars = set(clean_vendor + clean_pkg + clean_asin)

    for ch in seen_chars:
        for orig, norm_val in _LEVEL1_BUCKETS.get(ch, ()):
            if not norm_val:
                continue
            if norm_val in clean_vendor or norm_val in clean_pkg or norm_val in clean_asin:
                return 95, f"copycat:{orig}"
            if "toca" in toks:
                return 95, "copycat:toca"

    candidates = set()
    combined_len = len(clean_vendor + clean_pkg + clean_asin)
    for ch in seen_chars:
        for orig, norm_val in _LEVEL1_BUCKETS.get(ch, ()):
            if abs(len(norm_val) - combined_len) > 30:
                continue
            candidates.add((orig, norm_val))

    for orig, norm_val in candidates:
        try:
            if orig.lower() == "fifa":
                continue
            if similarity(clean_vendor, norm_val) >= 0.90 \
               or similarity(clean_pkg, norm_val) >= 0.90 \
               or similarity(clean_asin, norm_val) >= 0.90:
                return 90, f"copycat:{orig}"
            if similarity(clean_vendor, norm_val) >= 0.80 \
               or similarity(clean_pkg, norm_val) >= 0.80 \
               or similarity(clean_asin, norm_val) >= 0.80:
                return 75, f"copycat:{orig}"
        except Exception:
            continue

    game_intent = _has_game_intent(fields, raw_lower)

    if has_safe_context and not game_intent:
        return 0, None

    # --- Roblox family ---
    has_obby = "obby" in toks or any(t.endswith("obby") for t in toks)
    has_escape = "escape" in toks
    has_parkour = "parkour" in toks
    has_rf = ("rainbow" in toks and "friends" in toks)
    has_roblox_ref = (
        "roblox" in raw_lower or
        any(x in toks for x in ("roblox","obby","tycoon","adoptme",
             "murder","bedwars","towerofhell","arsenal","brookhaven"))
    )

    has_barry_prison = (
        ("barry" in toks and "prison" in toks) or
        ("barry" in toks and any(w in toks for w in ("escape","run","obby","chase")))
    )

    if has_barry_prison and not has_safe_context and game_intent:
        return 92, "copycat:roblox_family:barry_prison"

    if ((has_obby and has_escape) or
        (has_escape and (has_parkour or has_rf)) or
        has_rf or has_roblox_ref):
        if not has_safe_context and game_intent:
            return 92, "copycat:roblox_family:obby_escape"

    if has_rf and not has_safe_context and game_intent:
        return 92, "copycat:roblox_family:rainbow_friends"

    # --- Minecraft ---
    minecraft_exclude_tokens = (
        "security","guard","prison","chase","police","dog","cat",
        "dress","dressup","makeup","beauty","doll","princess","color","coloring","paint"
    )

    if not any(x in raw_lower for x in minecraft_exclude_tokens):
        kids_safe = ("makeup","dressup","beauty","doll","girls","kids","princess")
        if not any(k in raw_lower for k in kids_safe):
            MINE_EXCLUDE = {"puzzle","puzzles","blast","match","match3","merge","1010","tetris","cube","hex","hexa"}
            if not any(w in toks for w in MINE_EXCLUDE):
                mc_flags = 0
                if any(t.startswith(("block","blocky","blockcraft","blocker")) for t in toks):
                    mc_flags += 1
                if "craft" in toks or "crafting" in raw_lower:
                    mc_flags += 1
                if any(t.startswith("build") for t in toks):
                    mc_flags += 1
                if "world" in toks or "realm" in toks:
                    mc_flags += 1
                if "survival" in toks:
                    mc_flags += 1
                if any(t.startswith("pixel") for t in toks):
                    mc_flags += 1
                if mc_flags >= 2 and not has_safe_context and game_intent:
                    return (95 if mc_flags >= 3 else 92), "copycat:minecraft:block_craft"

    # --- Horror families (subset) ---
    if any(x in raw_lower for x in ("baby in yellow","yellow baby","babyinyellow")):
        if not has_safe_context and game_intent:
            return 94, "copycat:horror:yellowbaby"

    if any(x in raw_lower for x in ("hello neighbor","secretneighbor","helloengineer")):
        if not has_safe_context and game_intent:
            return 94, "copycat:horror:helloneighbor"

    if ("granny" in toks or "grandma" in toks) and ("escape" in toks or "chapter" in toks):
        if not has_safe_context and game_intent:
            return 94, "copycat:horror:granny"

    if any(x in raw_lower for x in ("poppy","huggy","wuggy","projectplaytime","boxyboo")):
        if not has_safe_context and game_intent:
            return 94, "copycat:horror:poppyplaytime"

    # --- Supercell ---
    if ("supercell" in raw_lower or any(t.startswith("clash") for t in toks)) \
       and not has_safe_context and game_intent:
        return 92, "copycat:supercell:clash_reference"

    # --- Geometry Dash ---
    if ("geometry" in toks and "dash" in toks) or "geometrydash" in raw_lower:
        if not has_safe_context and game_intent:
            return 93, "copycat:geometrydash:dash_pattern"

    # --- Level2 fallback ---
    if not has_safe_context:
        for r in LEVEL2_MEDIUM:
            if re.search(r"\b" + re.escape(r) + r"\b", raw_lower):
                if game_intent:
                    return 91, f"copycat:{r}:pattern"

    # --- Level1 token fallback ---
    for r, rn in _LEVEL1_NORMALIZED:
        r_leet = r.translate(LEET_MAP)
        if r in toks or r_leet in toks:
            if r.lower() not in LEVEL3_BLOCKED:
                return 95, f"copycat:{r}"

    return 0, None
# ----------------- PIRACY HELPERS -----------------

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
    text_norm = normalize_text_advanced(text)
    for b in KNOWN_IPTV_BRANDS:
        b_norm = normalize_text_advanced(b)
        if b_norm in text_norm:
            return True
    return False


def has_hard_iptv(text):
    return any(x in text for x in (
        "m3u","m3u8","xtream","epg","vod",
        "portal.php","tvportal","stalkerportal","ministra"
    ))


def is_non_video_category(cat):
    if not cat:
        return False

    cat = cat.lower()

    NON_VIDEO_CATEGORIES = (
        "tools",
        "utility",
        "utilities",
        "personalization",
        "wallpaper",
        "launcher",
        "productivity",
        "weather",
        "fitness",
        "health",
        "education",
        "kids",
        "kids & family",
        "finance",
        "shopping",
        "business",
        "music",
        "radio",
        "podcast",
        "news"
    )

    return any(nv in cat for nv in NON_VIDEO_CATEGORIES)
# ----------------- UNIFIED PIRACY DETECTION (FIELD-WEIGHTED) -----------------

_RE_M3U = re.compile(r"\.m3u8?\b|\bm3u8?\b", re.I)
_RE_XTREAM = re.compile(r"\bxtream\b|xtream[-_]code", re.I)
_RE_PORTAL = re.compile(r"\bportal\b|portal\.php", re.I)
_RE_PLAYLIST = re.compile(r"\bplaylist\b", re.I)
_RE_URLAPI = re.compile(r"\b(epg|vod|stream\.php|api/login|/api/)\b", re.I)

_STREAMING_BRANDS = {
    "nba","tnt","espn","bein","skysports","sonyten","starsports","ipl","laliga",
    "premierleague","championsleague","epl","bundesliga","ufc","f1","nfl","nhl"
}
_STREAMING_CORE = {
    "live","tv","stream","streaming","watch","hd","demand","ondemand",
    "show","shows","movie","movies"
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
    Returns: (is_piracy, type_str, score_int, matched_tokens_list)
    """
    title = (row.get("asin_display_name", "") or "").lower()
    short = (row.get("vendor_short_desc", "") or "").lower()
    longd = (row.get("vendor_long_desc1", "") or "").lower()
    pkg = (row.get("android_package_name", "") or "").lower()
    cat = (row.get("category_name_path", "") or "").lower()
    vendor = (row.get("vendor_name", "") or "").lower()

    fields = {
        "title": title,
        "short": short,
        "long": longd,
        "pkg": pkg,
        "cat": cat,
        "vendor": vendor
    }

    # brand-identifying fields ONLY
    brand_text = " ".join((title, pkg, vendor))


    # FORCE HIGH for known IPTV shell brands
    if has_known_iptv_brand(brand_text):
        return True, "iptv", 95, ["known_iptv_brand"]

    raw_text = " ".join((title, short, longd, pkg, cat, vendor))

    # --- GUARD ---
    if (
        is_non_video_category(cat)
        and not has_hard_iptv(raw_text)
    ):
        return False, None, 0, []


    tokens = set(re.findall(r"[a-z0-9]+", raw_text))
    leet_text = raw_text.translate(LEET_MAP)
    leet_tokens = set(re.findall(r"[a-z0-9]+", leet_text))

    def token_matches(word, field_text=None):
        if field_text is not None:
            if re.search(r"\b" + re.escape(word) + r"\b", field_text):
                return True
            if re.search(r"\b" + re.escape(word.translate(LEET_MAP)) + r"\b", field_text):
                return True
            return False
        return (word in tokens) or (word in leet_tokens)

    iptv_substrings = [
        "iptv", "iptvpro", "iptv-pro", "iptvplayer", "iptvplayerpro",
        "iboplayer", "iboplayerpro", "iboplay",
        "m3u", "m3u8",
        "xtream", "xstream",
        "stbemu", "stb-emu", "stbemupro",
        "smarters", "smarterspro",
        "smartiptv", "tivimate", "gseiptv", "lazyiptv",
        "livetvpro", "livechannelspro", "ottplayer", "ottstream",
        "tvportal", "tvportalpro",
        "stalkerportal", "ministra", "flussonic",
        "enigma2", "e2player",
        "stream.php", "portal.php", "api/login", "/api/", "url_api", "xmltv"
    ]

    matched_iptv = set()
    for sub in iptv_substrings:
        if sub and (
            sub in pkg or sub in title or sub in short or sub in longd or sub in vendor
        ):
            matched_iptv.add(sub)

    url_hits = []
    if _RE_M3U.search(raw_text): url_hits.append("m3u")
    if _RE_XTREAM.search(raw_text): url_hits.append("xtream")
    if _RE_PORTAL.search(raw_text): url_hits.append("portal")
    if _RE_PLAYLIST.search(raw_text): url_hits.append("playlist")
    if _RE_URLAPI.search(raw_text): url_hits.append("url_api")

    if url_hits:
        matched_iptv.update(url_hits)

    if matched_iptv:
        return True, "iptv", 95, sorted(matched_iptv)

    SAFE_CONTEXT = {
        "remote","remote-control","remotecontrol","tv-remote","universal remote",
        "ir","infrared","wallpaper","wallpapers","personalization",
        "camera","photo","photos","photography","editor","slideshow",
        "weather","forecast","watch","smartwatch",
        "fitness","health","home","smarthome",
        "automation","tools","tool","utility","utilities","ringtones","ringtone"
    }

    if any(k in raw_text for k in SAFE_CONTEXT):
        return False, None, 0, []

    STREAMING_PHRASES = [
        "watch live tv","watch tv online","live tv","tv live",
        "live channels","stream movies","free movies","watch movies",
        "live stream","live streaming","stream hd","online tv"
    ]

    for phrase in STREAMING_PHRASES:
        if phrase in raw_text:
            return True, "streaming", 92, [phrase]

    score = 0.0
    matched = set()
    details = []

    for b in _STREAMING_BRANDS:
        for fname, ftext in fields.items():
            if token_matches(b, ftext):
                wt = _FIELD_WEIGHTS.get(fname, 1.0)
                score += 20 * wt
                matched.add(b)
                details.append(f"{b}:{fname}")
                break

    for tkn in _STREAMING_CORE:
        for fname, ftext in fields.items():
            if token_matches(tkn, ftext):
                wt = _FIELD_WEIGHTS.get(fname, 1.0)
                score += 10 * wt
                matched.add(tkn)
                details.append(f"{tkn}:{fname}")
                break

    for w in _WEAK_TOKENS:
        for fname, ftext in fields.items():
            if token_matches(w, ftext):
                wt = _FIELD_WEIGHTS.get(fname, 1.0)
                score += 4 * wt
                matched.add(w)
                details.append(f"{w}:{fname}")
                break

    if "game" in cat or "games" in cat:
        score = max(score - 10, 0)

    for uh in url_hits:
        score += 30
        matched.add(uh)
        details.append(f"{uh}:url")

    VIDEO_HINTS = ["video","movie","movies","watch","tv","stream"]
    if score >= 50 and any(v in raw_text for v in VIDEO_HINTS):
        return True, "streaming", 92, sorted(details)

    return False, None, 0, []
# ----------------- SCORE APP -----------------
def score_app(row, patterns):
    vendor = norm_clean(row.get("vendor_name", ""))
    pkg = norm_clean(row.get("android_package_name", ""))
    asin = norm_clean(row.get("asin_display_name", ""))
    country = row.get("vendor_country", "")

    fields = {
        "pkg": (row.get("android_package_name", "") or "").lower(),
        "title": (row.get("asin_display_name", "") or "").lower(),
        "short": (row.get("vendor_short_desc", "") or "").lower(),
        "long": (row.get("vendor_long_desc1", "") or "").lower(),
        "vendor": (row.get("vendor_name", "") or "").lower(),
        "cat": (row.get("category_name_path", "") or "").lower()
    }

    # 1️⃣ COPYCAT (highest priority)
    cc_score, cc_label = copycat_check_v5(
        row.get("vendor_name","") or "",
        row.get("android_package_name","") or "",
        row.get("asin_display_name","") or "",
        fields
    )

    if cc_score and cc_label:
        return min(cc_score, 100), cc_label

    # 2️⃣ PIRACY
    piracy_res = detect_piracy(row)
    if piracy_res and piracy_res[0]:
        _, ptype, pscore, matched_list = piracy_res
        reason = ",".join(matched_list) if matched_list else ""
        if reason:
            return pscore, f"domain:piracy_{ptype}({reason})"
        else:
            return pscore, f"domain:piracy_{ptype}"

    # 3️⃣ STRUCTURAL (fallback)
    is_pk = pk_safe(country)
    s_score, s_reasons, learned = structural_v2(row, patterns, is_pk)
    final = min(s_score, 100)

    parts = []
    if s_reasons:
        parts.append("struct:" + ",".join(s_reasons))
    if learned:
        parts.append("learned:" + ",".join(learned))
    if not parts:
        parts.append("no_copycat")

    return final, " | ".join(parts)
# ----------------- VENDOR AGGREGATION -----------------
def aggregate_vendor(df):
    out = {}
    for v, sub in df.groupby("vendor_code"):
        top = sub.sort_values("app_fraud_score", ascending=False).iloc[0]
        top_score = float(top["app_fraud_score"])
        top_reason = top["app_reason"]
        top_asin = top.get("asin", "")

        age_vals = [x for x in sub.get("vendor_age_months", []) if pd.notna(x) and x != ""]
        vendor_age_months = int(age_vals[0]) if age_vals else None

        copycats = set()
        for r in sub["app_reason"]:
            m = re.findall(r"copycat:([a-z0-9_]+(?::[a-z0-9_]+)?)", str(r).lower())
            for c in m:
                copycats.add(c)

        vendor_copycat = "copycat:" + ",".join(sorted(copycats)) if copycats else "no_copycat"

        rest = []
        if "struct:" in str(top_reason):
            p = re.findall(r"struct:([^|]+)", str(top_reason))
            if p:
                rest.append("struct:" + p[0])
        if "learned:" in str(top_reason):
            p = re.findall(r"learned:([^|]+)", str(top_reason))
            if p:
                rest.append("learned:" + p[0])

        vendor_reason = vendor_copycat
        if rest:
            vendor_reason += " | " + " | ".join(rest)

        # CLUSTER PENALTY
        cluster_penalty = 0
        low_struct_count = 0
        for _, rr in sub.iterrows():
            try:
                app_score = float(rr.get("app_fraud_score", 0) or 0)
            except Exception:
                app_score = 0.0
            app_reason = str(rr.get("app_reason", "") or "")
            has_struct = "struct:" in app_reason
            if app_score < LOW_THRESHOLD and has_struct:
                low_struct_count += 1

        if vendor_age_months is not None and vendor_age_months < 3 and low_struct_count >= CLUSTER_MIN_APPS:
            cluster_penalty = CLUSTER_PENALTY_VALUE
            vendor_reason += f" | vendor_cluster_age_penalty_{cluster_penalty}"

        # PIRACY VENDOR CLUSTER
        iptv_count = 0
        streaming_count = 0
        for _, rr in sub.iterrows():
            r = str(rr.get("app_reason","") or "").lower()
            if "domain:piracy_iptv" in r:
                iptv_count += 1
            if "domain:piracy_streaming" in r:
                streaming_count += 1

        base_vendor_score = top_score
        if iptv_count >= 2:
            vendor_reason += f" | vendor_multiple_iptv_apps_{iptv_count}"
            base_vendor_score = max(base_vendor_score, 95.0)

        if streaming_count >= 3:
            vendor_reason += f" | vendor_multiple_streaming_apps_{streaming_count}"
            base_vendor_score = max(base_vendor_score, 92.0)

        final_vendor_score = min(base_vendor_score + cluster_penalty, 100.0)
        label = "HIGH" if final_vendor_score >= SCORE_THRESH_HIGH else (
            "MEDIUM" if final_vendor_score >= SCORE_THRESH_MED else "LOW"
        )

        tier_raw = str(top.get("vendor_trust_tier", "") or "").lower()
        if "gold" in tier_raw:
            final_vendor_score = 25.0
            label = "LOW"
            vendor_reason += " | trusted_vendor_gold_override"
        elif "platinum" in tier_raw:
            final_vendor_score = 15.0
            label = "LOW"
            vendor_reason += " | trusted_vendor_platinum_override"

        out[v] = {
            "vendor_fraud_score": final_vendor_score,
            "vendor_risk_label": label,
            "trigger_asin": top_asin,
            "trigger_reasons": vendor_reason
        }
    return out


# ----------------- I/O HELPERS -----------------
def load_csv(path):
    return pd.read_csv(path, dtype=str, keep_default_na=False)


def find_latest():
    files = glob.glob(os.path.join(INPUT_DIR, "*.csv"))
    return max(files, key=os.path.getmtime) if files else None


# ----------------- MAIN -----------------
def main():
    os.makedirs(INPUT_DIR, exist_ok=True)
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    if os.path.exists(DISABLED_FILE) and os.path.getsize(DISABLED_FILE) > 0:
        try:
            df_dis = load_csv(DISABLED_FILE)
        except Exception:
            df_dis = pd.DataFrame()
    else:
        df_dis = pd.DataFrame()

    patterns = extract_patterns(df_dis)

    latest = find_latest()
    if not latest:
        print("[ERROR] No input CSV found in 'input' folder.")
        sys.exit(1)

    try:
        df = load_csv(latest)
    except Exception as e:
        print("[ERROR] Failed to load input CSV:", e)
        sys.exit(1)

    required = [
        "vendor_code","vendor_name","vendor_country","asin","asin_display_name",
        "android_package_name","original_file_name","vendor_long_desc1",
        "vendor_short_desc","category_name","disable_reason","vendor_creation_date_utc",
        "vendor_trust_tier","category_name_path"
    ]
    for c in required:
        if c not in df.columns:
            df[c] = ""

    scores = []
    reasons = []
    age_months_list = []

    score_app_local = score_app

    for _, row in df.iterrows():
        age_months = get_vendor_age_months_from_row(row)
        age_months_list.append(age_months if age_months is not None else "")
        s, r = score_app_local(row, patterns)
        scores.append(s)
        reasons.append(r)

    df["app_fraud_score"] = scores
    df["app_reason"] = reasons
    df["vendor_age_months"] = age_months_list

    vendors = aggregate_vendor(df)

    df["vendor_fraud_score"] = df["vendor_code"].apply(
        lambda x: vendors.get(x, {}).get("vendor_fraud_score", 0.0)
    )
    df["vendor_risk_label"] = df["vendor_code"].apply(
        lambda x: vendors.get(x, {}).get("vendor_risk_label", "LOW")
    )
    df["vendor_trigger_asin"] = df["vendor_code"].apply(
        lambda x: vendors.get(x, {}).get("trigger_asin", "")
    )
    df["vendor_trigger_reasons"] = df["vendor_code"].apply(
        lambda x: vendors.get(x, {}).get("trigger_reasons", "")
    )

    out_cols = [
        "vendor_code","vendor_name","vendor_country",
        "asin","asin_display_name","category_name",
        "android_package_name","original_file_name",
        "app_fraud_score","app_reason",
        "vendor_age_months",
        "vendor_fraud_score","vendor_risk_label",
        "vendor_trigger_asin","vendor_trigger_reasons"
    ]

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = os.path.join(OUTPUT_DIR, f"fd7_age_cluster_predictions_{ts}.csv")

    df.to_csv(out_path, index=False, columns=out_cols)

    print("\n✔ FD7_AGE_CLUSTER V5 predictions written to:", out_path, "\n")


if __name__ == "__main__":
    main()
