# ----------------- COPYCAT FAMILIES -----------------

COPYCAT_FAMILIES = {

    # ================= ROBLOX =================
    "roblox": {
        "tokens": {
            "roblox","rblx","robux",
            "bloxburg","robloxs","robloxcorp","robloxian",
            "robloxia","robloxtown","robloxlife","robloxworld"
        },
        "context": {"obby","adoptme","bedwars","brookhaven","arsenal","tycoon","game"},
        "label": "copycat:roblox",
    },

    "roblox_family:obby_escape": {
        "tokens": {"obby","brookhaven","barry","bedwars","adoptme","arsenal","tycoon"},
        "context": {"escape","parkour","run","prison","jailbreak","adventure","story","roleplay","idle"},
        "label": "copycat:roblox_family/Idle_tycoon",
    },

    # ================= PLANTS VS ZOMBIES =================
    "plantsvszombies": {
        "tokens": {
            "plantsvszombies","pvz","pvz2","pvsz",
            "plants vs zombies","plants vs. zombies","plantsvszombie"
        },
        "context": {"plant","zombie","undead","defense","tower","strategy","wave","garden","lawn","battle"},
        "label": "copycat:plantsvszombies",
    },

    # ================= RETRO SPORTS =================
    "retro_bowl": {
        "tokens": {
            "retrobowl","retro bowl","retrofootball","retro football",
            "retro nfl","retrofootballgame","retro football game"
        },
        "context": {"football","touchdown","nfl","team","nhl","nba","game"},
        "label": "copycat:retro_bowl",
    },

    "baseball9": {
        "phrases": {"baseball 9","baseball9","baseballnine","baseball nine","baseball21"},
        "label": "copycat:baseball9",
    },

    # ================= TALKING TOM =================
    "talking_tom": {
        "tokens": {
            "talkingtom","talking tom","tomcat",
            "talking tom cat","talking tom gold run",
            "talking tom hero dash","talking tom jetski","talking tom pool"
        },
        "context": {"cat","pet","virtual","talk","dress","game","story","play","kids","character","avatar","fashion"},
        "label": "copycat:talking_tom",
    },

    # ================= TOCA STYLE =================
    "toca_style_world": {
        "tokens": {
            "toca","tocaboca","toca life","toca town",
            "toca home","toca city","toca dollhouse",
            "boca life","boca life town","boca life home",
            "boca life city","boca life dollhouse"
        },
        "context": {"life","world","town","home","city","dollhouse","roleplay","kids","fashion","character","avatar","dress","story","game","play"},
        "label": "copycat:toca_style_world",
    },

    # ================= FNAF =================
    "fnaf": {
        "tokens": {"fnaf","freddy","fazbear","five nights at freddy's","five nights at freddys"},
        "context": {"night","horror","survival","animatronic","jump scare","pizzeria","escape","creepy","scary","monster","fear","thrill"},
        "label": "copycat:fnaf",
    },

    # ================= AMONG US =================
    "amongus": {
        "tokens": {"amongus","among us","amogus","impostor","imposter","crewmate"},
        "context": {
            "impostor","crewmate","sus","space","ship","task","kill","vent",
            "emergency","meeting","betrayal","sabotage","multiplayer","party",
            "online","offline","friends","chat","voice","detective"," "
        },
        "label": "copycat:amongus",
    },

    # ================= MELON PLAYGROUND =================
    "melon_playground": {
        "tokens": {
            "melonplayground","melon playground","melon sim","melon simualtor","Human"
            "melon physics","melon sandbox","ragdoll melon","melon ragdoll",
            "melon physics simulator","melon physics sim",
            "melon sandbox simulator","melon sandbox sim"
        },
        "context": {"ragdoll","sandbox","physics","simulation","playground","voxel","fun","crazy","funny","silly","weird","wacky"},
        "label": "copycat:melon_playground",
    },

    # ================= MINECRAFT =================
    "minecraft:block_craft": {
        "tokens": {
            "minecraft","blockcraft","blockscraft","cubecraft",
            "pixelcraft","blockyworld","craftworld","worldcraft","block","craft","buildblock"
        },
        "context": {
            "blocky","builder","world","sandbox","survival",
            "exploration","simulation","voxel","pixel","cube",
            "shooter","war","combat","battle","gun","weapon","master"
        },
        "label": "copycat:minecraft:block_craft",
    },

    # ================= FREE FIRE =================
    "freefire": {
        "tokens": {
            "freefire","garena","ffmobile","ffmax","freefiremax",
            "freefirelite","garenaff","freefirepro","ffpro",
            "freefiregame","ffgame","ffmobilegame","ffmobilepro",
            "freefiremobile","freefiremobilegame","freefiremobilepro",
            "garenaffmobile","garenaffmobilegame","garenaffmobilepro"
        },
        "context": {
            "battle","battlegrounds","survival","shooter","gun","weapon",
            "combat","war","fight","multiplayer","team","arena","action",
            "fps","tps","zombie","mode","map","ranked","clan","guild",
            "event","tournament","custom","character","skin","vehicle",
            "driving","openworld"
        },
        "label": "copycat:freefire",
    },

    # ================= PK XD / GACHA =================
    "pkxd": {
        "tokens": {"pkxd","pk xd","pkd","pk-xd","pk-x d"},
        "context": {"avatar","world","kids","life","town","roleplay","virtual","school","fashion","character","dress","game","story","play"},
        "label": "copycat:pkxd",
    },

    "gachalife": {
        "tokens": {"gachalife","gacha","gachalife2","gachalifeworld","gachaclub","gachaverse","Aha","avatar"},
        "context": {"gacha","anime","dress","roleplay","story","life","town","virtual","kids","school","fashion","character","avatar","game","world","fun"},
        "label": "copycat:gachalife/Avatar_world",
    },

    # ================= BRAWL / STUMBLE / SONIC =================
    "brawlstars": {
        "tokens": {"brawlstars","brawl stars","brawlstar","brawl star","brawl"},
        "context": {"brawl","arena","battle","stars","star"},
        "label": "copycat:brawlstars",
    },

    "stumbleguys": {
        "tokens": {"stumbleguys","stumble guys","stumble guy","stumble guy game","stumble guy mobile"},
        "context": {"fall","race","knockout","party","multiplayer","obstacle","level","fun","crazy","funny","silly","weird","wacky"},
        "label": "copycat:stumbleguys",
    },

    "sonic": {
        "tokens": {
            "sonic","sonic the hedgehog","sonicthehedgehog",
            "sonic dash","sonicrings","sonicspeed","sonic speed",
            "sonic ring","sonicrunner","sonic runner"
        },
        "context": {"hedgehog","dash","rings","speed","run","platform","adventure","level","music","obstacle"},
        "label": "copycat:sonic",
    },

    # ================= RAGDOLL / GEOMETRY / SUBWAY =================
    "ragdoll_generic": {
        "tokens": {
            "ragdoll","ragdolls",
            "ragdoll simulator",
            "ragdoll physics","rag doll physics"
        },
        "context": {"sandbox","physics","playground","simulation"},
        "label": "copycat:ragdoll",
    },

    "geometrydash": {
        "tokens": {
            "geometrydash","geometry dash","geo dash",
            "geo dash game","geometrydashgame",
            "geometry dash mobile","geometrydashmobile"
        },
        "context": {"platform","jump","rhythm","obstacle","level","music"},
        "label": "copycat:geometrydash",
    },

    "subwaysurfers": {
        "tokens": {"subwaysurfers"},
        "context": {"runner","run","surf","chase"},
        "label": "copycat:subwaysurfers",
    },

    # ================= HORROR V2 =================
    "horror:yellowbaby": {
        "phrases": {
            "babyinyellow","baby in yellow","yellow baby",
            "babysitter horror","baby escape","baby chapter"
        },
        "label": "copycat:horror:yellowbaby",
    },

    "horror:labubu": {
        "tokens": {"labubu","bubulab","doll labubu","labubu doll"},
        "context": {"horror","doll"},
        "label": "copycat:horror:labubu",
    },

    "horror:helloneighbor": {
        "tokens": {"helloneighbor","secretneighbor","helloengineer","neighbor","hello neighbor"},
        "context": {"stealth","escape","horror","house"},
        "label": "copycat:horror:helloneighbor",
    },

    "horror:granny": {
        "tokens": {"granny","grandma","grannygame","grannyescape","grannymobile","grannyhorror","grannyhouse"},
        "context": {"escape","house","horror","survival","stealth"},
        "label": "copycat:horror:granny",
    },

    "horror:poppyplaytime": {
        "tokens": {
            "poppyplaytime","huggy","wuggy","boxyboo",
            "poppy playtime","poppy play time",
            "poppyplaytimechapter","poppyplaytimechapter1","poppyplaytimechapter2",
            "poppyplaytimechapterone","poppyplaytimechaptertwo",
            "poppyplaytimegame","poppyplaytimehorror"
        },
        "context": {"factory","escape","horror","survival","puzzle","chapter","toy"},
        "label": "copycat:horror:poppyplaytime",
    },

    "horror:icescream": {
        "phrases": {
            "ice scream","icescream","ice scream game",
            "ice scream horror","ice scream escape",
            "icescreamgame","icescreamhorror","icescreamescape"
        },
        "label": "copycat:horror:icescream",
    },

    "horror:baldi": {
        "tokens": {
            "baldi","baldisbasics","baldiescape","baldigame",
            "baldimobile","baldihorror","baldiinthebasics","baldiinthebasicsgame"
        },
        "context": {"school","education","horror","escape","teacher","classroom","math","student"},
        "label": "copycat:horror:baldi",
    },

    "horror:amanda": {
        "tokens": {
            "amandatheexplorer","amanda","amanda horror",
            "amanda escape","amanda game",
            "amandatheexplorergame","amandatheexplorermobile"
        },
        "context": {"tv","tape","horror","escape","explorer","adventure","mystery"},
        "label": "copycat:horror:amanda",
    },

    "horror:sirenhead": {
        "tokens": {
            "sirenhead","siren head","sirenheadgame",
            "sirenheadhorror","sirenheadescape","sirenheadmobile"
        },
        "context": {"forest","monster","horror","survival","creature","escape","scary","thrill"},
        "label": "copycat:horror:sirenhead",
    },

    "horror:scp": {
        "tokens": {
            "scp","scpfoundation","scp game",
            "scp horror","scp escape","scp containment breach","scp facility"
        },
        "context": {"containment","breach","facility","horror","monster","escape","survival","creature","experiment"},
        "label": "copycat:horror:scp",
    },

    "horror:backrooms": {
        "tokens": {
            "backrooms","back room","back rooms",
            "backrooms game","backrooms horror",
            "backrooms escape","backrooms survival"
        },
        "context": {"liminal","level","maze","horror","escape","survival","creepy","scary","thrill"},
        "label": "copycat:horror:backrooms",
    },
}
