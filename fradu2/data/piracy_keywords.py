# ----------------- IPTV / STREAMING KEYWORDS -----------------

KNOWN_IPTV_BRANDS = {
    "ibo player",
    "iboplayer",
    "tivimate",
    "smarters",
    "xciptv",
    "ottplayer",
}

_STREAMING_BRANDS = {
    "nba","tnt","espn","bein","skysports","sonyten","starsports",
    "ipl","laliga","premierleague","championsleague","epl",
    "bundesliga","ufc","f1","nfl","nhl"
}

_STREAMING_CORE = {
    "live","tv","stream","streaming","watch","hd","demand",
    "ondemand","show","shows","movie","movies"
}

_WEAK_TOKENS = {
    "sports","highlights","replay","replays","match"
}

_FIELD_WEIGHTS = {
    "pkg": 3.0,
    "title": 2.0,
    "short": 1.5,
    "long": 1.2,
    "vendor": 1.8,
    "cat": 1.0
}
