"""Coletor do Mapa de ciberataques.

Recolhe ameaças reais, notícias de cibersegurança e alertas sobre Portugal, e escreve:
    <out>/events.json   ameaças geolocalizadas (feixes e impactos no globo)
    <out>/news.json     notícias ordenadas por importância
    <out>/alerts.json   alertas de Portugal (vítimas de ransomware e notícias portuguesas)

Uso:  python collector.py --out data        (uma recolha; é o que o GitHub Actions corre)
O server.py importa este módulo e repete a recolha de 10 em 10 minutos.
Só usa a biblioteca padrão do Python.
"""
import argparse, email.utils, html, json, os, random, re, socket, time, urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, "geo-cache.json")
UA = "Mozilla/5.0 (compatible; cti-globe/1.0)"

# Num site público, os nomes das vítimas vêm de reivindicações de grupos criminosos, por confirmar.
# Com False, o ecrã mostra só país, setor e grupo. Ponha True apenas para uso interno.
SHOW_VICTIM_NAMES = False

# ------------------------------------------------------------------ utilidades
def get(url, timeout=30, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")

# ------------------------------------------------------------------ chaves (keys.json local, ou variáveis de ambiente / Secrets do GitHub)
class NoKey(Exception):
    """Fonte que precisa de chave e ainda não a tem: não é um erro, só fica à espera."""

def load_keys():
    k = {}
    try:
        with open(os.path.join(HERE, "keys.json"), encoding="utf-8") as f:
            k = json.load(f)
    except Exception:
        pass
    clean = lambda v: v.strip() if isinstance(v, str) and v.strip() and not v.strip().startswith("COLE_") else ""
    return {"cloudflare": clean(os.environ.get("CLOUDFLARE_API_TOKEN")) or clean(k.get("cloudflare_api_token")),
            "abuseipdb": clean(os.environ.get("ABUSEIPDB_KEY")) or clean(k.get("abuseipdb_key"))}
KEYS = load_keys()

def utcnow():
    return datetime.now(timezone.utc)

def iso(d):
    return d.astimezone(timezone.utc).isoformat(timespec="seconds") if d else ""

def parse_time(s):
    if not s:
        return None
    s = str(s).strip()
    try:
        d = email.utils.parsedate_to_datetime(s)  # datas RSS
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00").replace(" ", "T", 1))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        return None

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

def ip_lines(text, limit):
    ips = [l.strip() for l in text.splitlines() if IP_RE.match(l.strip())]
    random.shuffle(ips)
    return ips[:limit]

def write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, path)

# ------------------------------------------------------------------ geolocalização (ip-api.com, lotes de 100, cache em disco)
try:
    with open(CACHE, encoding="utf-8") as f:
        GEO = json.load(f)
except Exception:
    GEO = {}
_last_batch = [0.0]

def geolocate(ips):
    todo = [ip for ip in dict.fromkeys(ips) if ip not in GEO]
    for i in range(0, len(todo), 100):
        wait = 4.2 - (time.time() - _last_batch[0])
        if wait > 0:
            time.sleep(wait)
        body = json.dumps([{"query": ip} for ip in todo[i:i + 100]]).encode()
        req = urllib.request.Request("http://ip-api.com/batch?fields=status,query,country,countryCode,city,lat,lon,isp,as",
                                     data=body, headers={"User-Agent": UA, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                for g in json.loads(r.read()):
                    ok = g.get("status") == "success"
                    GEO[g.get("query", "")] = {k: g.get(k) for k in ("country", "countryCode", "city", "lat", "lon", "isp", "as")} if ok else None
        except Exception as e:
            print("  geolocalização falhou:", e)
            break
        finally:
            _last_batch[0] = time.time()
    write_json(CACHE, GEO)
    return {ip: GEO.get(ip) for ip in ips}

CENTROIDS = {
 "US": (39.8, -98.6), "CA": (56.1, -106.3), "MX": (23.6, -102.5), "BR": (-14.2, -51.9), "AR": (-38.4, -63.6), "CL": (-35.7, -71.5),
 "CO": (4.6, -74.3), "PE": (-9.2, -75.0), "VE": (6.4, -66.6), "EC": (-1.8, -78.2), "UY": (-32.5, -55.8), "PY": (-23.4, -58.4), "BO": (-16.3, -63.6),
 "CR": (9.7, -83.8), "PA": (8.5, -80.8), "GT": (15.8, -90.2), "DO": (18.7, -70.2), "PR": (18.2, -66.6), "JM": (18.1, -77.3), "HN": (15.2, -86.2), "SV": (13.8, -88.9),
 "GB": (54.0, -2.0), "IE": (53.4, -8.2), "FR": (46.6, 2.2), "DE": (51.2, 10.4), "ES": (40.4, -3.7), "PT": (39.6, -8.2), "IT": (42.8, 12.5),
 "NL": (52.1, 5.3), "BE": (50.5, 4.5), "LU": (49.8, 6.1), "CH": (46.8, 8.2), "AT": (47.5, 14.6), "DK": (56.3, 9.5), "SE": (60.1, 18.6), "NO": (60.5, 8.5),
 "FI": (61.9, 25.7), "IS": (64.9, -19.0), "PL": (51.9, 19.1), "CZ": (49.8, 15.5), "SK": (48.7, 19.7), "HU": (47.2, 19.5), "RO": (45.9, 24.9), "BG": (42.7, 25.5),
 "GR": (39.1, 21.8), "HR": (45.1, 15.2), "SI": (46.2, 14.995), "RS": (44.0, 21.0), "BA": (43.9, 17.7), "UA": (48.4, 31.2), "BY": (53.7, 27.95), "RU": (55.75, 37.6),
 "LT": (55.2, 23.9), "LV": (56.9, 24.6), "EE": (58.6, 25.0), "MD": (47.4, 28.4), "TR": (39.0, 35.2), "CY": (35.1, 33.4), "MT": (35.9, 14.4),
 "IL": (31.0, 34.9), "AE": (23.4, 53.8), "SA": (23.9, 45.1), "QA": (25.4, 51.2), "KW": (29.3, 47.5), "BH": (26.0, 50.6), "OM": (21.5, 55.9), "JO": (30.6, 36.2),
 "LB": (33.9, 35.9), "IR": (32.4, 53.7), "IQ": (33.2, 43.7), "EG": (26.8, 30.8), "MA": (31.8, -7.1), "DZ": (28.0, 1.7), "TN": (33.9, 9.5), "NG": (9.1, 8.7),
 "GH": (7.9, -1.0), "KE": (-0.02, 37.9), "ZA": (-30.6, 22.9), "ET": (9.1, 40.5), "TZ": (-6.4, 34.9), "UG": (1.4, 32.3), "SN": (14.5, -14.5), "CI": (7.5, -5.5),
 "AO": (-11.2, 17.9), "MZ": (-18.7, 35.5), "CM": (7.4, 12.4), "CV": (16.0, -24.0), "IN": (20.6, 79.0), "PK": (30.4, 69.3), "BD": (23.7, 90.4), "LK": (7.9, 80.8),
 "NP": (28.4, 84.1), "CN": (35.9, 104.2), "HK": (22.3, 114.2), "TW": (23.7, 121.0), "JP": (36.2, 138.3), "KR": (35.9, 127.8), "SG": (1.35, 103.8), "MY": (4.2, 102.0),
 "TH": (15.9, 101.0), "VN": (14.1, 108.3), "PH": (12.9, 121.8), "ID": (-0.8, 113.9), "AU": (-25.3, 133.8), "NZ": (-40.9, 174.9), "KZ": (48.0, 66.9), "UZ": (41.4, 64.6),
 "AZ": (40.1, 47.6), "GE": (42.3, 43.4), "AM": (40.1, 45.0), "MN": (46.9, 103.8), "KH": (12.6, 104.99), "MM": (21.9, 95.96),
}
SECTORS = {
 "Manufacturing": "Indústria", "Healthcare": "Saúde", "Government & Defense": "Governo e defesa", "Professional Services": "Serviços profissionais",
 "Technology": "Tecnologia", "Education": "Educação", "Financial Services": "Serviços financeiros", "Construction": "Construção",
 "Retail": "Retalho", "Transportation/Logistics": "Transportes e logística", "Transportation": "Transportes", "Energy": "Energia",
 "Energy & Utilities": "Energia e utilities", "Telecommunication": "Telecomunicações", "Hospitality and Tourism": "Turismo",
 "Agriculture and Food Production": "Agroalimentar", "Business Services": "Serviços", "Consumer Services": "Serviços ao consumidor",
 "Public Sector": "Setor público", "Not Found": "", "Other": "", "": "",
}

# ------------------------------------------------------------------ ameaças
def from_ips(ips, src, typ, label, sev, extra=None):
    geo = geolocate(ips)
    out = []
    for ip in ips:
        g = geo.get(ip)
        if not g or g.get("lat") is None:
            continue
        x = (extra or {}).get(ip, {})
        out.append({"id": f"{src}:{ip}", "kind": "src", "type": typ, "source": src, "ip": ip,
                    "lat": g["lat"], "lon": g["lon"], "city": g.get("city") or "", "cc": g.get("countryCode") or "",
                    "isp": g.get("isp") or g.get("as") or "", "label": x.get("label", label), "sev": x.get("sev", sev), "time": x.get("time", "")})
    return out

def src_dshield():
    ips, extra = [], {}
    for r in json.loads(get("https://isc.sans.edu/api/sources/attacks/300?json")):
        ip = r.get("ip", "")
        if not IP_RE.match(ip):
            continue
        ip = ".".join(str(int(p)) for p in ip.split("."))
        a = int(r.get("attacks") or 0)
        ips.append(ip)
        extra[ip] = {"label": f"Varrimento contra {a:,} alvos".replace(",", " "), "sev": 2 + (a > 2000) + (a > 5000), "time": r.get("lastseen", "")}
    return from_ips(ips, "DShield (SANS ISC)", "scan", "Varrimento", 2, extra)

BLOCKLIST = [("ssh", "botnet", "Força bruta SSH", 3), ("apache", "exploit", "Ataque a servidor web", 3),
             ("bots", "botnet", "Bot a atacar formulários e fóruns", 2), ("mail", "phish", "Ataque a servidor de email", 2),
             ("bruteforcelogin", "exploit", "Força bruta em logins web", 3), ("sip", "scan", "Ataque a telefonia VoIP", 2)]
def src_blocklist():
    out = []
    for name, typ, label, sev in BLOCKLIST:
        out += from_ips(ip_lines(get(f"https://lists.blocklist.de/lists/{name}.txt"), 120), "blocklist.de", typ, label, sev)
    return out

def src_cins():
    return from_ips(ip_lines(get("https://cinsscore.com/list/ci-badguys.txt"), 250), "CINS Army", "scan", "IP com má reputação a sondar redes", 2)

def src_feodo():
    data = json.loads(get("https://feodotracker.abuse.ch/downloads/ipblocklist.json"))
    extra = {r["ip_address"]: {"label": " ".join(f"Servidor C2 {r.get('malware') or ''} ({r.get('status')})".split()),
                               "sev": 5 if r.get("status") == "online" else 4, "time": r.get("last_online") or r.get("first_seen") or ""}
             for r in data if r.get("ip_address")}
    return from_ips(list(extra), "Feodo Tracker (abuse.ch)", "botnet", "Servidor C2", 4, extra)

def src_openphish():
    hosts = []
    for url in get("https://openphish.com/feed.txt").splitlines():
        m = re.match(r"https?://([^/:?#]+)", url.strip())
        if m:
            hosts.append(m.group(1).lower())
    hosts = list(dict.fromkeys(hosts))
    random.shuffle(hosts)
    socket.setdefaulttimeout(4)
    def res(h):
        try:
            return h, socket.gethostbyname(h)
        except Exception:
            return h, None
    with ThreadPoolExecutor(16) as ex:
        pairs = [(h, ip) for h, ip in ex.map(res, hosts[:150]) if ip]
    extra = {ip: {"label": f"Site de phishing alojado aqui ({h})", "sev": 3} for h, ip in pairs}
    return from_ips(list(extra), "OpenPhish", "phish", "Site de phishing", 3, extra)

def victim_event(r, src="ransomware.live"):
    cc = (r.get("country") or "").upper()
    if cc not in CENTROIDS:
        return None
    lat, lon = CENTROIDS[cc]
    sector = SECTORS.get(r.get("activity") or "", r.get("activity") or "")
    group = r.get("group") or r.get("group_name") or "grupo desconhecido"
    name = r.get("victim") or r.get("post_title") or ""
    when = r.get("attackdate") or r.get("discovered") or r.get("published") or ""
    label = f"Vítima reivindicada por {group}" + (f" · {sector}" if sector else "")
    if SHOW_VICTIM_NAMES and name:
        label = f"{name} · " + label
    jitter = random.Random(name + when)  # posição estável entre recolhas
    return {"id": "rw:" + name + when, "kind": "dst", "type": "ransom", "source": src,
            "lat": lat + jitter.uniform(-1.2, 1.2), "lon": lon + jitter.uniform(-1.2, 1.2), "cc": cc, "city": "", "isp": "",
            "label": label, "sev": 5, "time": when, "_name": name, "_group": group, "_sector": sector, "_press": r.get("press")}

RECENT_VICTIMS = []
def src_ransomware():
    RECENT_VICTIMS[:] = json.loads(get("https://api.ransomware.live/v2/recentvictims"))
    return [e for e in (victim_event(r) for r in RECENT_VICTIMS) if e]

# ------------------------------------------------------------------ setas reais: Cloudflare Radar (DDoS, país de origem → país alvo)
def arc_event(eid, typ, source, o, t, label, sev, when, seed, ip=None, city="", isp=""):
    """Seta entre dois países (ou entre um IP geolocalizado e um país)."""
    rnd = random.Random(seed)  # posição estável entre recolhas
    tl, tn = CENTROIDS[t]
    e = {"id": eid, "kind": "arc", "type": typ, "source": source, "cc": o, "tcc": t,
         "tlat": tl + rnd.uniform(-1.5, 1.5), "tlon": tn + rnd.uniform(-1.5, 1.5),
         "label": label, "sev": sev, "time": when, "city": city, "isp": isp}
    if ip:
        g = GEO.get(ip) or {}
        e.update(ip=ip, lat=g.get("lat"), lon=g.get("lon"))
    else:
        ol, on = CENTROIDS[o]
        e.update(lat=ol + rnd.uniform(-1.5, 1.5), lon=on + rnd.uniform(-1.5, 1.5))
    return e

def _cc(item, side):
    for k in (f"{side}CountryAlpha2", f"{side}LocationAlpha2", f"{side}Alpha2", f"{side}Country"):
        v = item.get(k)
        if isinstance(v, str) and len(v) == 2:
            return v.upper()
    return ""

def cf_pairs(layer, token):
    url = f"https://api.cloudflare.com/client/v4/radar/attacks/{layer}/top/attacks?limit=50&dateRange=1d&format=json"
    d = json.loads(get(url, headers={"Authorization": "Bearer " + token}))
    if not d.get("success", True):
        raise RuntimeError(str(d.get("errors"))[:150])
    for v in (d.get("result") or {}).values():  # a lista vem em result.top_0
        if isinstance(v, list) and v and isinstance(v[0], dict) and _cc(v[0], "origin"):
            return v
    return []

def src_cloudflare():
    token = KEYS["cloudflare"]
    if not token:
        raise NoKey("falta o token em keys.json (ver README)")
    out, now = [], iso(utcnow())
    for layer, label in (("layer7", "DDoS a aplicações web (HTTP)"), ("layer3", "DDoS de rede (camadas 3 e 4)")):
        for it in cf_pairs(layer, token):
            o, t = _cc(it, "origin"), _cc(it, "target")
            if o not in CENTROIDS or t not in CENTROIDS or o == t:
                continue
            val = float(it.get("value") or 0)
            n = max(1, min(14, round(val * 1.5)))  # mais setas para os pares com mais ataques
            for k in range(n):
                out.append(arc_event(f"cf:{layer}:{o}:{t}:{k}", "ddos", "Cloudflare Radar", o, t,
                                     f"{label} · {val:.1f}% dos ataques travados pela Cloudflare nas últimas 24 h",
                                     min(5, 2 + int(val // 4)), now, f"{layer}{o}{t}{k}"))
    return out

# ------------------------------------------------------------------ setas reais: AbuseIPDB (IP atacante → país de quem o denunciou)
ABUSE_CACHE = os.path.join(HERE, "abuse-cache.json")
ABUSE_DAILY = 950   # o plano gratuito dá 1000 consultas por dia
ABUSE_PER_RUN = 25
CATS = {4: ("ddos", "DDoS"), 14: ("scan", "Varrimento de portas"), 18: ("botnet", "Força bruta"), 22: ("botnet", "Força bruta SSH"),
        5: ("botnet", "Força bruta FTP"), 21: ("exploit", "Ataque a aplicação web"), 15: ("exploit", "Intrusão"), 16: ("exploit", "Injeção SQL"),
        9: ("exploit", "Proxy aberto"), 7: ("phish", "Phishing"), 11: ("phish", "Spam por email"), 19: ("botnet", "Bot malicioso"),
        20: ("botnet", "Máquina comprometida"), 23: ("botnet", "Equipamento IoT comprometido")}

def src_abuseipdb(candidates):
    key = KEYS["abuseipdb"]
    if not key:
        raise NoKey("falta a chave em keys.json (ver README)")
    try:
        with open(ABUSE_CACHE, encoding="utf-8") as f:
            cache = json.load(f)
    except Exception:
        cache = {}
    today = utcnow().strftime("%Y-%m-%d")
    if cache.get("day") != today:
        cache.update(day=today, used=0)
    ips = cache.setdefault("ips", {})
    now = time.time()
    for ip in [ip for ip, v in ips.items() if now - v["t"] > 48 * 3600]:
        del ips[ip]
    todo = [ip for ip in dict.fromkeys(candidates) if ip not in ips]
    random.shuffle(todo)
    budget = max(0, min(ABUSE_PER_RUN, ABUSE_DAILY - cache["used"]))
    for ip in todo[:budget]:
        try:
            d = json.loads(get(f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=7&verbose",
                               headers={"Key": key, "Accept": "application/json"}))["data"]
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise RuntimeError("chave recusada pelo AbuseIPDB")
            if e.code == 429:
                cache["used"] = ABUSE_DAILY  # limite do dia atingido
                break
            continue
        cache["used"] += 1
        reps = {}
        for r in d.get("reports") or []:  # guarda só país, data e categorias (os comentários ficam de fora)
            cc = (r.get("reporterCountryCode") or "").upper()
            if cc in CENTROIDS and cc not in reps:
                reps[cc] = {"at": r.get("reportedAt") or "", "cats": r.get("categories") or []}
        ips[ip] = {"t": now, "score": d.get("abuseConfidenceScore") or 0, "total": d.get("totalReports") or 0, "reports": reps}
    write_json(ABUSE_CACHE, cache)
    out = []
    for ip, v in ips.items():
        g = GEO.get(ip)
        if not g or g.get("lat") is None:
            continue
        o = (g.get("countryCode") or "").upper()
        for cc, r in list(v["reports"].items())[:6]:
            if cc == o:
                continue
            typ, what = next((CATS[c] for c in r["cats"] if c in CATS), ("scan", "Atividade maliciosa"))
            out.append(arc_event(f"abuse:{ip}:{cc}", typ, "AbuseIPDB", o, cc,
                                 f"{what} · denunciado por uma vítima neste país · confiança de abuso {v['score']}%",
                                 2 + (v["score"] >= 50) + (v["score"] >= 90) + (v["total"] > 500), r["at"], ip + cc,
                                 ip=ip, city=g.get("city") or "", isp=g.get("isp") or ""))
    return out

THREATS = [("ransomware.live", src_ransomware), ("Feodo Tracker (abuse.ch)", src_feodo), ("DShield (SANS ISC)", src_dshield),
           ("blocklist.de", src_blocklist), ("OpenPhish", src_openphish), ("CINS Army", src_cins)]

# ------------------------------------------------------------------ notícias
NEWS_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", False),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", False),
    ("The Record", "https://therecord.media/feed", False),
    ("SecurityWeek", "https://www.securityweek.com/feed/", False),
    ("Google Notícias", "https://news.google.com/rss/search?q=" + urllib.parse.quote(
        '(ciberataque OR "ataque informático" OR ransomware OR "fuga de dados" OR hackers OR "ataque cibernético") Portugal when:7d')
        + "&hl=pt-PT&gl=PT&ceid=PT:pt-150", True),
]
WEIGHTS = [
    (r"ransomware", 3), (r"zero[- ]?day|0-day", 3), (r"actively exploited|under active attack|exploited in (the )?wild|in attacks", 3),
    (r"data breach|breach|leak|stolen|fuga de dados|dados (pessoais|expostos)", 2), (r"critical|crítica", 2),
    (r"hospital|health|saúde|government|governo|ministry|ministério|critical infrastructure|energy|energia|airport|aeroporto|bank|banco|water|power grid", 2),
    (r"million|milhões|billion", 2), (r"ciberataque|cyberattack|cyber attack|ataque informático|ataque cibernético|hack(ed|ers)?", 1),
    (r"nation[- ]state|apt\d*|north korea|coreia do norte|russia|rússia|china|iran|irão", 1), (r"ddos|botnet|supply[- ]chain|wiper", 1),
]
NOISE = re.compile(r"webinar|podcast|deal|sale|discount|review:|best .* (of|for) 20|how to |sponsored|week in review", re.I)
FOREIGN = re.compile(r"\b(macau|brasil|angola|moçambique|cabo verde|espanha|eua|estados unidos|reino unido|frança|alemanha|índia|china|japão|austrália|canadá)\b", re.I)
PT_WORDS = re.compile(r"\b(portugal|portugu[eê]s\w*|lisboa|porto|cncs|polícia judiciária|santa casa|cgd|edp)\b", re.I)

def strip_tags(s):
    return html.unescape(re.sub(r"<[^>]+>", " ", s or "")).strip()

def fetch_news():
    items, now = [], utcnow()
    for name, url, is_pt in NEWS_FEEDS:
        try:
            root = ET.fromstring(get(url))
        except Exception as e:
            print(f"  notícias {name}: falhou — {e}")
            continue
        for it in root.iter("item"):
            title = strip_tags(it.findtext("title"))
            link = (it.findtext("link") or "").strip()
            when = parse_time(it.findtext("pubDate"))
            if not title or not link.startswith("http") or not when or NOISE.search(title):
                continue
            source = name
            if name == "Google Notícias" and " - " in title:  # "Título - Jornal"
                title, source = title.rsplit(" - ", 1)
            pt = bool(PT_WORDS.search(title)) or (is_pt and not FOREIGN.search(title))
            age_h = max(0, (now - when).total_seconds() / 3600)
            if age_h > (7 * 24 if pt else 72):
                continue
            low = title.lower()
            score = sum(w for rx, w in WEIGHTS if re.search(rx, low)) + (4 if pt else 0) - age_h / 12
            items.append({"id": re.sub(r"\W+", "", low)[:80], "title": title, "source": source, "url": link,
                          "time": iso(when), "score": round(score, 2), "pt": pt})
    seen, out = set(), []
    for n in sorted(items, key=lambda x: -x["score"]):
        if n["id"] in seen:
            continue
        seen.add(n["id"])
        out.append(n)
    return out[:60]

# ------------------------------------------------------------------ alertas de Portugal
PT_HISTORY = []
_pt_last = [0.0]
def fetch_pt_victims():
    """Histórico de vítimas em Portugal (a rota só aceita 1 pedido por minuto: pedimos no máximo de 30 em 30 min)."""
    if time.time() - _pt_last[0] > 1800:
        try:
            PT_HISTORY[:] = json.loads(get("https://api.ransomware.live/v2/countryvictims/PT"))
            _pt_last[0] = time.time()
        except Exception as e:
            print("  vítimas PT: falhou —", e)
    seen, out = set(), []
    for r in PT_HISTORY + [r for r in RECENT_VICTIMS if (r.get("country") or "").upper() == "PT"]:
        e = victim_event(dict(r, country="PT"))
        if e and e["id"] not in seen:
            seen.add(e["id"])
            out.append(e)
    return out

STOP = {"ciberataque", "ataque", "ataques", "informático", "cibernético", "dados", "clientes", "portugal", "português", "portuguesa",
        "empresa", "alvo", "pode", "após", "para", "sobre", "mais", "como", "está", "foram", "pela", "pelo", "confirma", "milhões",
        "hackers", "fuga", "expõe", "expostos", "registos", "investiga", "possível", "possíveis", "alerta", "ransomware", "pessoais",
        "ciberataques", "segurança", "informáticos", "sofre", "sofreu", "vítima", "vítimas", "contra", "entre", "três", "dois"}

def build_alerts(news, pt_victims):
    now, alerts = utcnow(), []
    for v in pt_victims:
        when = parse_time(v["time"])
        if not when or now - when > timedelta(days=14):
            continue
        related, name = [], (v["_name"] or "").lower()
        tokens = [t for t in re.split(r"[\s.,\-_/]+", re.sub(r"\.(pt|com|net|org|eu)$", "", name)) if len(t) > 3]
        press = v.get("_press") or {}
        if isinstance(press, dict) and press.get("source", "").startswith("http"):
            related.append({"title": "Notícia associada pelo ransomware.live", "source": urllib.parse.urlparse(press["source"]).netloc, "url": press["source"]})
        for n in news:
            if tokens and any(t in n["title"].lower() for t in tokens):
                related.append({k: n[k] for k in ("title", "source", "url")})
        who = (v["_name"] + " · ") if SHOW_VICTIM_NAMES and v["_name"] else ""
        alerts.append({
            "id": v["id"], "kind": "ransom", "time": iso(when), "lat": v["lat"], "lon": v["lon"],
            "title": "Ataque de ransomware reivindicado em Portugal",
            "detail": f"{who}Organização portuguesa" + (f" do setor {v['_sector'].lower()}" if v["_sector"] else "")
                      + f", reivindicada pelo grupo {v['_group']}. Reivindicação ainda não confirmada.",
            "news": related[:3],
        })
    # notícias portuguesas recentes, agrupadas por história (vários jornais sobre o mesmo caso = um alerta)
    stories = []
    for n in sorted(news, key=lambda x: x["time"]):
        when = parse_time(n["time"])
        if not (n["pt"] and when and now - when < timedelta(hours=48) and n["score"] >= 3):
            continue
        words = {w for w in re.findall(r"\w{4,}", n["title"].lower()) if w not in STOP}
        for s in stories:
            if words & s["words"] and len(words & s["words"]) / max(1, min(len(words), len(s["words"]))) >= .2:
                s["items"].append(n)
                s["words"] |= words
                break
        else:
            stories.append({"words": words, "items": [n]})
    for s in stories:
        first, latest = s["items"][0], s["items"][-1]
        alerts.append({"id": "news:" + first["id"], "kind": "news", "time": latest["time"], "lat": 39.6, "lon": -8.2,
                       "title": "Ciberataque em Portugal nas notícias", "detail": latest["title"],
                       "news": [{k: n[k] for k in ("title", "source", "url")} for n in reversed(s["items"][-3:])],
                       "count": len(s["items"])})
    alerts.sort(key=lambda a: a["time"], reverse=True)
    return alerts[:20]

# ------------------------------------------------------------------ recolha
def run_once(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    KEYS.update(load_keys())  # apanha chaves novas sem reiniciar o servidor
    events, sources = [], []
    def attackers():  # IPs atacantes já recolhidos, para o AbuseIPDB dizer quem os denunciou
        return [e["ip"] for e in sorted(events, key=lambda e: -e.get("sev", 0)) if e.get("ip") and e["kind"] == "src"]
    for name, fn in THREATS + [("Cloudflare Radar", src_cloudflare), ("AbuseIPDB", lambda: src_abuseipdb(attackers()))]:
        t0 = time.time()
        try:
            ev = fn()
            sources.append({"name": name, "ok": True, "count": len(ev), "updated": iso(utcnow()), "error": ""})
            events += ev
            print(f"  {name}: {len(ev)} ({time.time() - t0:.0f}s)")
        except NoKey as e:
            sources.append({"name": name, "ok": None, "count": 0, "updated": iso(utcnow()), "error": str(e)})
            print(f"  {name}: {e}")
        except Exception as e:
            sources.append({"name": name, "ok": False, "count": 0, "updated": iso(utcnow()), "error": str(e)[:160]})
            print(f"  {name}: falhou — {e}")
    news = fetch_news()
    print(f"  notícias: {len(news)} ({sum(n['pt'] for n in news)} de Portugal)")
    alerts = build_alerts(news, fetch_pt_victims())
    print(f"  alertas Portugal: {len(alerts)}")
    clean = [{k: v for k, v in e.items() if not k.startswith("_")} for e in events]
    stamp = iso(utcnow())
    write_json(os.path.join(out_dir, "events.json"), {"generated": stamp, "sources": sources, "events": clean})
    write_json(os.path.join(out_dir, "news.json"), {"generated": stamp, "items": news})
    write_json(os.path.join(out_dir, "alerts.json"), {"generated": stamp, "items": alerts})
    return len(clean), len(news), len(alerts)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "data"))
    a = ap.parse_args()
    print("A recolher…")
    print("Feito: %d ameaças, %d notícias, %d alertas de Portugal" % run_once(a.out))
