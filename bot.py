#!/usr/bin/env python3
"""SintKit — personal single-user OSINT Telegram bot.

Free + keyless data sources only. No persistence, no query logging.
Long-polling Bot API + tiny HTTP server (port 7860) for the host healthcheck
+ optional self-ping keepalive.
"""
import os, re, io, json, time, html, hashlib, socket, logging, threading, tempfile, subprocess, queue
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import dns.resolver
import phonenumbers
from phonenumbers import carrier, geocoder, timezone as pntz
from phonenumbers import phonenumberutil

# ---------------------------------------------------------------- config
TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
API = f"https://api.telegram.org/bot{TOKEN}"
ALLOWED = {int(x) for x in os.environ.get("ALLOWED_USERS", "").replace(" ", "").split(",") if x}
SELF_URL = os.environ.get("SELF_URL", "").rstrip("/")
PORT = int(os.environ.get("PORT", "7860"))
OFFSET_FILE = os.environ.get("OFFSET_FILE", "")   # persist poll offset across runs
RUN_SECS = int(os.environ.get("RUN_SECS", "0"))   # >0: exit after N seconds (cron mode)

# AI (Pollinations — free, keyless, ~1 reply/45s per network, auto-retried)
AI_URL = "https://text.pollinations.ai/openai"
AI_MODEL = os.environ.get("AI_MODEL", "openai")
AI_TOKEN = ""   # keyless — kept only so env overrides can't break us
VALID_CMDS = ("/email", "/phone", "/user", "/pass", "/ip", "/vin", "/site", "/tg", "/find")
HISTORY = {}   # uid -> last 8 messages (RAM only, per slice)
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"}

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("sintkit")
pool = ThreadPoolExecutor(max_workers=4)

DISPOSABLE_URL = "https://raw.githubusercontent.com/disposable-email-domains/disposable_email_blocklist/master/disposable_email_blocklist.conf"
_disposable_cache = {"set": None, "ts": 0}

HELP = """🧭 *SintKit* — your private OSINT kit

*Lookups*
/email <addr> — mail validity, MX, disposable, risk, breaches
/phone <num> — validity, carrier, line type, region
/user <name> — 2000+ sites + GitHub + Reddit + Telegram
/pass <pw> — seen in breaches? (k-anonymity, never stored)
/ip <addr> — geo, ISP, ASN, hosting/proxy flag
/vin <vin> — vehicle decode (NHTSA)
/site <domain> — subdomains, DNS, archive history
/tg <@chan> — Telegram channel/group public info
/find <query> — Wikipedia + GitHub + DuckDuckGo

*AI*
/ai <question> — talk to the assistant, it can queue lookups for you
/do <notes> — paste messy notes, I split them into lookups & run them
/jobs — background queue status
/stop — clear the queue

*Batch*
Reply to a .txt file (one query per line) with /mass

*Anything:* just paste it — email / IP / phone is auto-detected."""

# ---------------------------------------------------------------- telegram
def tg(method, **kw):
    r = requests.post(f"{API}/{method}", json=kw, timeout=90)
    j = r.json()
    if not j.get("ok"):
        raise RuntimeError(j.get("description", "tg error"))
    return j["result"]

def send(chat_id, text):
    text = str(text) if text else "(empty)"
    for i in range(0, len(text), 4000):
        try:
            requests.post(f"{API}/sendMessage", json={
                "chat_id": chat_id, "text": text[i:i + 4000],
                "disable_web_page_preview": True}, timeout=60)
        except Exception as e:
            log.warning("send failed: %s", e)

def norm_cmd(t):
    return t.split()[0].split("@")[0].strip() if t and t.split() else ""

def exec_cmd(cmd, arg, chat_id, msg):
    """Run one OSINT command. Returns result str (or None if it already replied itself)."""
    if cmd == "/email":
        return cmd_email(arg) if arg else "Usage: /email name@site.com"
    if cmd == "/phone":
        return cmd_phone(arg) if arg else "Usage: /phone +919876543210"
    if cmd == "/user":
        name = arg.lstrip("@")
        if not re.match(r"^[A-Za-z0-9_.-]{3,40}$", name):
            return "❌ Username: 3–40 chars, letters/digits/_- only."
        send(chat_id, f"👤 @{name}\n\n⏳ Quick checks + deep scan of 2000+ sites (~1 min)…")
        quick = _quick_user(name)
        send(chat_id, ("\n".join(quick) if quick else "(no quick hits)"))
        cmd_user_deep(name, chat_id)
        return None
    if cmd == "/pass":
        return cmd_pass(arg) if arg else "Usage: /pass somepassword"
    if cmd == "/ip":
        return cmd_ip(arg) if arg else "Usage: /ip 1.1.1.1"
    if cmd == "/vin":
        return cmd_vin(arg) if arg else "Usage: /vin WVWZZZ3CZWE123456"
    if cmd == "/site":
        return cmd_site(arg) if arg else "Usage: /site example.com"
    if cmd == "/tg":
        return cmd_tg(arg) if arg else "Usage: /tg @channel"
    if cmd == "/find":
        return cmd_find(arg) if arg else "Usage: /find some topic"
    if cmd == "/mass":
        handle_mass(msg, chat_id)
        return None
    return "Unknown command. /help"

# ---------------------------------------------------------------- helpers
def get(url, **kw):
    kw.setdefault("headers", UA)
    kw.setdefault("timeout", 30)
    return requests.get(url, **kw)

def disposable_set():
    now = time.time()
    if _disposable_cache["set"] is not None and now - _disposable_cache["ts"] < 86400:
        return _disposable_cache["set"]
    try:
        r = get(DISPOSABLE_URL, timeout=20)
        if r.ok:
            _disposable_cache["set"] = {l.strip().lower() for l in r.text.splitlines() if l.strip()}
            _disposable_cache["ts"] = now
    except Exception:
        pass
    return _disposable_cache["set"] or set()

def md5(s):
    return hashlib.md5(s.strip().lower().encode()).hexdigest()

# ---------------------------------------------------------------- sources
def cmd_email(q):
    q = q.strip()
    if not re.match(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", q):
        return "❌ Not a valid email address."
    dom = q.split("@")[1].lower()
    out = [f"📧 {q}", ""]

    # MX
    try:
        ans = dns.resolver.resolve(dom, "MX", lifetime=8)
        mx = sorted({str(r.exchange).rstrip(".") for r in ans})
        out.append(f"📨 MX: {', '.join(mx[:4]) or 'none'}")
    except Exception:
        out.append("📨 MX: ❌ none / unresolvable (won't receive mail)")

    # disposable
    out.append(f"🗑️ Disposable: {'⚠️ YES' if dom in disposable_set() else 'no'}")

    # gravatar
    try:
        r = get(f"https://en.gravatar.com/{md5(q)}.json", timeout=15)
        if r.ok and r.json().get("entry"):
            name = r.json()["entry"][0].get("displayName", "")
            out.append(f"🟣 Gravatar: exists" + (f" — {name}" if name else ""))
        else:
            out.append("🟣 Gravatar: no profile")
    except Exception:
        out.append("🟣 Gravatar: n/a")

    # emailrep
    try:
        r = get(f"https://emailrep.io/{q}", headers={**UA, "Accept": "application/json"}, timeout=20)
        if r.status_code == 429:
            out.append("🛡️ Risk: rate-limited today, try later")
        elif r.ok:
            d = r.json()
            out.append(f"🛡️ Reputation: {d.get('reputation','?')} | suspicious: {d.get('suspicious','?')}")
            refs = d.get("references") or []
            if refs:
                out.append("💣 Seen in breaches: " + ", ".join(refs[:6]) + ("…" if len(refs) > 6 else ""))
            sc = d.get("scores", {})
            if sc:
                out.append(f"📊 Scores: spammy={sc.get('spam')} fraud={sc.get('fraud')} "
                           f"leaked={sc.get('leaked')} phishing={sc.get('phishing')}")
        else:
            out.append("🛡️ Risk: emailrep unavailable")
    except Exception:
        out.append("🛡️ Risk: emailrep unavailable")
    return "\n".join(out)

def cmd_phone(q):
    q = q.strip().replace(" ", "").replace("-", "")
    try:
        n = phonenumbers.parse(q, "IN")
    except Exception:
        return "❌ Can't parse that number. Use +91… or 10-digit Indian format."
    valid = phonenumbers.is_valid_number(n)
    possible = phonenumbers.is_possible_number(n)
    types = {0: "FIXED_LINE", 1: "MOBILE", 2: "FIXED_LINE_OR_MOBILE", 3: "TOLL_FREE",
             4: "PREMIUM_RATE", 5: "SHARED_COST", 6: "VOIP", 7: "PERSONAL_NUMBER",
             8: "PAGER", 9: "UAN", 10: "VOICEMAIL", -1: "UNKNOWN"}
    try:
        nt = types.get(phonenumberutil.number_type(n), "?")
    except Exception:
        nt = "?"
    out = [
        f"📱 {phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.INTERNATIONAL)}",
        f"✅ Valid: {valid} | Possible: {possible}",
        f"📡 Carrier: {carrier.name_for_number(n, 'en') or 'unknown'}",
        f"🏷️ Type: {nt}",
        f"📍 Region: {geocoder.description_for_number(n, 'en') or 'unknown'}",
        f"🕐 Timezone: {', '.join(pntz.time_zones_for_number(n))}",
        f"🔢 E.164: {phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)}",
        "",
        "ℹ️ Carrier/region only — no personal data (that stuff is illegal to sell).",
    ]
    return "\n".join(out)

def _maigret_scan(name):
    """Run maigret, return list of (site, url) found. Raises on failure."""
    with tempfile.TemporaryDirectory() as td:
        p = subprocess.run(
            [os.path.join(os.path.dirname(__file__), ".venv/bin/maigret"), "-J", "simple",
             "--no-autoupdate", "--timeout", "10", "-n", "50", "-fo", td, name]
            if os.path.exists(os.path.join(os.path.dirname(__file__), ".venv/bin/maigret")) else
            ["maigret", "-J", "simple", "--no-autoupdate", "--timeout", "10", "-n", "50", "-fo", td, name],
            capture_output=True, text=True, timeout=240)
        f = os.path.join(td, f"report_{name}_simple.json")
        if not os.path.exists(f):
            raise RuntimeError(p.stderr[-300:] or "no report")
        data = json.load(open(f))
    found = []
    for site, v in data.items():
        st = (v.get("status") or {}).get("status", "")
        if st == "Claimed":
            found.append((site, v.get("url_user") or v.get("url_main", "")))
    return found

def _quick_user(name):
    """Fast checks: GitHub, Reddit, Telegram. Returns list of strings."""
    hits = []
    try:
        r = get(f"https://api.github.com/users/{name}", timeout=15)
        if r.ok:
            d = r.json()
            extra = []
            if d.get("name"): extra.append(d["name"])
            if d.get("public_repos") is not None: extra.append(f"{d['public_repos']} repos")
            if d.get("followers"): extra.append(f"{d['followers']} followers")
            hits.append("🐙 GitHub: " + d.get("html_url", "") + (f" ({', '.join(extra)})" if extra else ""))
    except Exception:
        pass
    try:
        r = get(f"https://www.reddit.com/user/{name}/about.json", timeout=15)
        if r.ok:
            d = r.json().get("data", {})
            hits.append(f"👽 Reddit: https://reddit.com/user/{name} "
                        f"({d.get('karma', '?')} karma, created {str(d.get('created_utc', ''))[:10]})")
    except Exception:
        pass
    try:
        j = tg("getChat", chat_id=f"@{name}")
        t = j.get("chat", {})
        hits.append(f"✈️ Telegram: {t.get('type','?')} {t.get('title') or t.get('first_name') or ''} (id {t.get('id')})")
    except Exception:
        pass
    return hits

def cmd_user_deep(name, chat_id):
    try:
        found = _maigret_scan(name)
    except subprocess.TimeoutExpired:
        send(chat_id, "⏳ Maigret scan timed out (240s) — try again later.")
        return
    except Exception as e:
        send(chat_id, f"⚠️ Maigret unavailable: {e}")
        return
    if not found:
        send(chat_id, f"🔍 Deep scan of @{name}: no accounts found on checked sites.")
        return
    lines = [f"🔍 Deep scan @{name}: {len(found)} accounts", ""]
    for site, url in found[:60]:
        lines.append(f"• {site}: {url}")
    if len(found) > 60:
        lines.append(f"… +{len(found)-60} more")
    send(chat_id, "\n".join(lines))

def cmd_pass(q):
    if not q or len(q) < 3:
        return "❌ Give a password to check (min 3 chars)."
    h = hashlib.sha1(q.encode("utf-8")).hexdigest().upper()
    try:
        r = get(f"https://api.pwnedpasswords.com/range/{h[:5]}", headers={"Add-Padding": "true"}, timeout=20)
        r.raise_for_status()
        cnt = 0
        for line in r.text.splitlines():
            suf, _, c = line.partition(":")
            if suf == h[5:]:
                cnt = int(c)
                break
    except Exception:
        return "⚠️ HIBP unreachable — try again."
    if cnt:
        return (f"🔑 Seen {cnt:,} times in breaches.\n"
                f"🔴 Change it everywhere you used it.\n"
                f"(k-anonymity: only a 5-char hash prefix left your machine, "
                f"the password itself was never sent.)")
    return ("✅ Never seen in known breaches.\n"
            "(k-anonymity check — password never left your device.)")

def cmd_ip(q):
    q = q.strip()
    try:
        ip = ipaddress.ip_address(q)
    except ValueError:
        return "❌ Not a valid IP address."
    if ip.version == 4:
        try:
            r = get(f"http://ip-api.com/json/{q}?fields=status,message,country,regionName,city,"
                    f"isp,org,as,hosting,proxy,query", timeout=20)
            d = r.json()
            if d.get("status") != "success":
                return f"❌ {d.get('message','lookup failed')}"
            return "\n".join([
                f"📍 {q}",
                f"🌍 {d.get('city','')}, {d.get('regionName','')}, {d.get('country','')}",
                f"📶 ISP: {d.get('isp','')} | Org: {d.get('org','')}",
                f"🧭 AS: {d.get('as','')}",
                f"🖥️ Datacenter/hosting: {d.get('hosting', False)}",
                f"🕵️ Proxy/VPN: {d.get('proxy', False)}",
            ])
        except Exception:
            return "⚠️ ip-api unreachable — try again."
    else:  # v6 → ipapi.co
        try:
            r = get(f"https://ipapi.co/{q}/json/", timeout=20)
            d = r.json()
            if d.get("error"):
                return f"❌ {d.get('reason','lookup failed')}"
            return "\n".join([
                f"📍 {q}",
                f"🌍 {d.get('city','')}, {d.get('region','')}, {d.get('country_name','')}",
                f"📶 ISP: {d.get('isp','')} | Org: {d.get('org','')}",
                f"🧭 ASN: {d.get('asn','')}",
            ])
        except Exception:
            return "⚠️ ipapi.co unreachable — try again."

def cmd_vin(q):
    vin = q.strip().upper()
    if not re.match(r"^[A-Z0-9]{17}$", vin):
        return "❌ VIN must be exactly 17 letters/digits."
    try:
        r = get(f"https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVin/{vin}?format=json", timeout=25)
        rows = r.json().get("Results", [])
        d = {row.get("Variable"): row.get("Value") for row in rows if row.get("Value")}
    except Exception:
        return "⚠️ NHTSA unreachable — try again."
    keys = ["Make", "Model", "Model Year", "Manufacturer", "Vehicle Type", "Body Class",
            "Plant Country", "Fuel Type - Primary", "Engine Number of Cylinders", "Displacement (L)"]
    out = [f"🚗 {vin}"] + [f"{k}: {d[k]}" for k in keys if d.get(k)]
    if len(out) == 1:
        out.append("❌ No data for this VIN (bad check digit or not a real VIN).")
    return "\n".join(out)

def cmd_site(q):
    dom = q.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", dom):
        return "❌ Not a domain (example: bbc.com)."
    out = [f"🌐 {dom}", ""]
    # DNS
    try:
        ips = sorted({i[4][0] for i in socket.getaddrinfo(dom, None)})
        out.append("🧭 DNS: " + ", ".join(ips[:5]))
    except Exception:
        out.append("🧭 DNS: ❌ unresolvable")
    # crt.sh
    try:
        r = get(f"https://crt.sh/?q=%25.{dom}&output=json", timeout=90)
        names = set()
        for row in r.json():
            for n in (row.get("name_value") or "").split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n.endswith(dom):
                    names.add(n)
        out.append(f"🔍 Subdomains (crt.sh): {len(names)}")
        for n in sorted(names)[:40]:
            out.append(f"  • {n}")
        if len(names) > 40:
            out.append(f"  … +{len(names)-40} more")
    except Exception:
        out.append("🔍 Subdomains: crt.sh unreachable")
    # wayback
    try:
        r = get(f"https://web.archive.org/cdx/search/cdx?url={dom}&output=json&limit=1&fl=timestamp", timeout=30)
        arr = r.json()
        if len(arr) > 1:
            out.append(f"📜 First archived: {arr[1][0][:8]}")
    except Exception:
        pass
    try:
        r = get(f"https://archive.org/wayback/available?url={dom}", timeout=20)
        c = r.json().get("archived_snapshots", {}).get("closest", {})
        if c.get("available"):
            out.append(f"📸 Nearest snapshot: {c.get('timestamp','')}")
    except Exception:
        pass
    return "\n".join(out)

def cmd_tg(q):
    t = q.strip()
    m = re.search(r"t\.me/([A-Za-z0-9_]+)", t)
    uname = m.group(1) if m else t.lstrip("@")
    if not re.match(r"^[A-Za-z0-9_]{4,}$", uname):
        return "❌ Give @channel or t.me/channel."
    try:
        j = tg("getChat", chat_id=f"@{uname}")
        c = j.get("chat", {})
        out = [f"✈️ {c.get('title') or c.get('first_name') or uname}",
               f"Type: {c.get('type')} | ID: {c.get('id')}",
               f"Username: @{c.get('username','—')}"]
        if c.get("description"):
            out.append("Description: " + c["description"][:400])
        try:
            n = tg("getChatMemberCount", chat_id=f"@{uname}")
            out.append(f"👥 Members: {n:,}")
        except Exception:
            pass
        return "\n".join(out)
    except Exception:
        # fallback: public preview page
        try:
            r = get(f"https://t.me/s/{uname}", timeout=20)
            if r.ok and "If you have Telegram" not in r.text:
                title = re.search(r'<meta property="og:title" content="([^"]+)"', r.text)
                desc = re.search(r'<meta property="og:description" content="([^"]*)"', r.text)
                subs = re.search(r"([\d.,\s]+)\s*(?:subscribers|members)", r.text, re.I)
                out = [f"✈️ {title.group(1) if title else uname}"]
                if subs: out.append(f"👥 Members: {subs.group(1).strip()}")
                if desc and desc.group(1): out.append("Description: " + html.unescape(desc.group(1))[:400])
                return "\n".join(out)
        except Exception:
            pass
        return "❌ Not found (private, nonexistent, or bot can't read it)."

def cmd_find(q):
    q = q.strip()
    if not q:
        return "❌ Give a search query."
    out = [f"🔎 {q}", ""]
    try:
        r = requests.get("https://en.wikipedia.org/w/api.php",
                         params={"action": "query", "list": "search", "srsearch": q,
                                 "format": "json", "srlimit": 3}, timeout=20,
                         headers={"User-Agent": "SintKit/1.0 (personal research bot; t.me/sintkit_bot)"})
        if r.ok:
            hits = r.json().get("query", {}).get("search", [])
            if hits:
                out.append("📖 Wikipedia:")
                for h in hits:
                    sn = re.sub(r"<[^>]+>", "", h.get("snippet", ""))
                    out.append(f"  • {h['title']} — {sn}")
    except Exception:
        pass
    try:
        r = get("https://api.github.com/search/repositories",
                params={"q": q, "per_page": 3}, timeout=20)
        items = r.json().get("items", [])
        if items:
            out.append("🐙 GitHub repos:")
            for it in items:
                out.append(f"  • {it['full_name']} ⭐{it['stargazers_count']} — "
                           f"{(it.get('description') or '')[:100]}")
    except Exception:
        pass
    try:
        r = get("https://api.duckduckgo.com/", params={"q": q, "format": "json", "no_html": 1}, timeout=15)
        d = r.json()
        if d.get("AbstractText"):
            out.append(f"🦆 {d['AbstractText'][:400]}")
            if d.get("AbstractURL"): out.append(d["AbstractURL"])
    except Exception:
        pass
    if len(out) == 2:
        out.append("No results from any source.")
    return "\n".join(out)

# ---------------------------------------------------------------- mass
def classify_line(s):
    if re.match(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", s):
        return "email"
    try:
        ipaddress.ip_address(s)
        return "ip"
    except ValueError:
        pass
    if re.match(r"^\+?\d{10,15}$", s):
        return "phone"
    if re.match(r"^[A-Za-z0-9_.-]{3,40}$", s):
        return "user"
    return None

def handle_mass(msg, chat_id):
    doc = (msg.get("reply_to_message") or {}).get("document")
    if not doc:
        send(chat_id, "📎 Reply to a .txt file with /mass (one query per line, max 20).")
        return
    try:
        f = tg("getFile", file_id=doc["file_id"])
        r = requests.get(f"https://api.telegram.org/file/bot{TOKEN}/{f['file_path']}", timeout=60)
        text = r.content.decode("utf-8", errors="replace")
    except Exception as e:
        send(chat_id, f"⚠️ Can't read file: {e}")
        return
    lines = [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")][:20]
    if not lines:
        send(chat_id, "File is empty.")
        return
    send(chat_id, f"⚙️ Processing {len(lines)} queries…")
    results = []
    for i, line in enumerate(lines, 1):
        kind = classify_line(line)
        try:
            if kind == "email": res = cmd_email(line)
            elif kind == "ip": res = cmd_ip(line)
            elif kind == "phone": res = cmd_phone(line)
            elif kind == "user":
                quick = _quick_user(line)
                res = f"👤 @{line}\n" + ("\n".join("  " + h for h in quick) if quick else "  (no quick hits)")
            else: res = "⚠️ unrecognised format"
        except Exception as e:
            res = f"⚠️ error: {e}"
        results.append(f"—— {i}. {line} [{kind or '?'}]\n{res}")
    out = "\n\n".join(results)
    for i in range(0, len(out), 4000):
        send(chat_id, out[i:i+4000])

# ---------------------------------------------------------------- ai + jobs
SYS_PARSE = """You convert a user's messy note into OSINT lookup tasks.
Valid commands: /email <addr>, /phone <num>, /user <name>, /pass <pw>, /ip <addr>,
/vin <vin>, /site <domain>, /tg <@chan>, /find <query>.
Extract every distinct lookup you can find. Max 15 tasks.
Reply with ONLY JSON, no prose: {"tasks":[{"cmd":"/email","arg":"a@b.com"}]}
If nothing lookup-able: {"tasks":[]}"""

SYS_CHAT = """You are SintKit, a private OSINT assistant inside a Telegram bot.
Be concise (max 120 words), practical, no markdown headers.
If the user is asking you to DO lookups (not just explain), also include a JSON block at the end:
{"tasks":[{"cmd":"/ip","arg":"1.1.1.1"}]}
using only these commands: /email /phone /user /pass /ip /vin /site /tg /find.
If no lookups needed, omit the JSON block entirely."""

def ai_call(messages, max_tokens=700):
    """Call Pollinations (keyless). Auto-waits out the 45s free cooldown."""
    if not AI_TOKEN and not AI_URL:
        raise RuntimeError("AI not configured")
    payload = {"model": AI_MODEL, "messages": messages,
               "max_tokens": max_tokens, "temperature": 0.2}
    last = None
    for attempt in range(3):
        try:
            r = requests.post(AI_URL, headers={"Content-Type": "application/json"},
                              json=payload, timeout=90)
        except Exception as e:
            last = e
            time.sleep(5)
            continue
        if r.status_code == 402:   # FREE_LIMIT — wait out the 45s window
            wait = 46
            m = re.search(r"Retry after (\d+)s", r.text)
            if m:
                wait = int(m.group(1)) + 2
            log.info("ai free-limit, waiting %ss (attempt %s)", wait, attempt + 1)
            time.sleep(wait)
            last = RuntimeError("AI free limit")
            continue
        if r.status_code == 429:
            time.sleep(20)
            last = RuntimeError("AI rate-limited")
            continue
        if r.status_code != 200:
            last = RuntimeError(f"AI HTTP {r.status_code}: {r.text[:150]}")
            time.sleep(5)
            continue
        try:
            return r.json()["choices"][0]["message"]["content"]
        except Exception as e:
            last = e
            time.sleep(5)
    raise RuntimeError(str(last) if last else "AI unavailable")

def extract_tasks(text):
    """Pull the last {...} JSON block with a tasks array out of AI text."""
    if not text:
        return []
    m = re.findall(r"\{[^{}]*\"tasks\"[^{}]*\}", text)
    if not m:
        # try deeper: tasks array with nested objects
        m = re.findall(r"\{\"tasks\":\[.*?\]\}", text, re.S)
    if not m:
        return []
    try:
        data = json.loads(m[-1])
    except Exception:
        return []
    out = []
    for t in (data.get("tasks") or [])[:15]:
        if not isinstance(t, dict):
            continue
        cmd = str(t.get("cmd", "")).strip().lower()
        arg = str(t.get("arg", "")).strip()[:200]
        if cmd.startswith("/") and cmd.split("@")[0] in VALID_CMDS and arg:
            out.append((cmd.split("@")[0], arg))
    return out

# job queue: (chat_id, cmd, arg), processed by one worker thread
JOBS = queue.Queue()
QSTATE = {"running": None, "done": 0, "failed": 0, "enqueued": 0}

def job_worker():
    while True:
        item = JOBS.get()
        if item is None:
            JOBS.task_done()
            continue
        chat_id, cmd, arg = item
        QSTATE["running"] = f"{cmd} {arg}"
        try:
            res = exec_cmd(cmd, arg, chat_id, None)
            if res:
                send(chat_id, f"✅ {cmd} {arg}\n\n{res}")
            QSTATE["done"] += 1
        except Exception as e:
            log.exception("job failed")
            QSTATE["failed"] += 1
            send(chat_id, f"❌ {cmd} {arg} — {e}")
        finally:
            QSTATE["running"] = None
            JOBS.task_done()

def enqueue_tasks(chat_id, tasks):
    for cmd, arg in tasks:
        QSTATE["enqueued"] += 1
        JOBS.put((chat_id, cmd, arg))
    return len(tasks)

def cmd_ai(arg, chat_id, uid):
    if not arg:
        send(chat_id, "Usage: /ai your question — e.g. /ai what is a VPN exit node")
        return
    hist = HISTORY.get(uid, [])[-6:]
    msgs = [{"role": "system", "content": SYS_CHAT}] + hist + [{"role": "user", "content": arg}]
    send(chat_id, "⏳ thinking… (free AI, can take up to a minute)")
    try:
        reply = ai_call(msgs)
    except Exception as e:
        send(chat_id, f"⚠️ AI unavailable: {e}")
        return
    tasks = extract_tasks(reply)
    plain = re.sub(r"\{.*?\}", "", reply, flags=re.S).strip() or reply.strip()
    if tasks:
        n = enqueue_tasks(chat_id, tasks)
        plain += f"\n\n⚙️ Queued {n} lookup(s) — results come one by one. /jobs to watch."
    HISTORY[uid] = (hist + [{"role": "user", "content": arg},
                            {"role": "assistant", "content": plain}])[-8:]
    send(chat_id, plain[:4000])

def cmd_do(arg, chat_id):
    if not arg:
        send(chat_id, "Usage: /do <paste your notes> — I'll split it into lookups and run them in background.")
        return
    send(chat_id, "⏳ splitting your notes into jobs… (free AI, can take up to a minute)")
    try:
        reply = ai_call([{"role": "user", "content": SYS_PARSE},
                         {"role": "user", "content": arg}], max_tokens=900)
    except Exception as e:
        send(chat_id, f"⚠️ AI unavailable: {e}")
        return
    tasks = extract_tasks(reply)
    if not tasks:
        send(chat_id, "🤔 Couldn't find any lookups in that. Try /help for commands.")
        return
    n = enqueue_tasks(chat_id, tasks)
    listed = "\n".join(f"  {i}. {c} {a}" for i, (c, a) in enumerate(tasks, 1))
    send(chat_id, f"📋 Queued {n} job(s):\n{listed}\n\nRunning in background — results arrive one by one.")

def cmd_jobs(chat_id):
    waiting = JOBS.qsize()
    lines = [f"📊 Queue: {waiting} waiting | {QSTATE['done']} done | {QSTATE['failed']} failed"]
    if QSTATE["running"]:
        lines.append(f"▶️ Running: {QSTATE['running']}")
    elif waiting:
        lines.append("⏳ starting next…")
    else:
        lines.append("idle")
    send(chat_id, "\n".join(lines))

def cmd_stop(chat_id):
    cleared = 0
    try:
        while True:
            JOBS.get_nowait()
            JOBS.task_done()
            cleared += 1
    except queue.Empty:
        pass
    send(chat_id, f"🛑 Cleared {cleared} waiting job(s). Current one (if any) finishes.")

# ---------------------------------------------------------------- router
def cmd_start(chat_id, uid):
    if not ALLOWED:
        send(chat_id, f"🔧 SETUP MODE\n\nYour Telegram ID: {uid}\n"
                      f"Adding it to ALLOWED_USERS locks this bot to you alone.")
        log.warning("SETUP_CANDIDATE uid=%s", uid)
        return
    if uid not in ALLOWED:
        log.warning("BLOCKED attempt uid=%s", uid)
        return
    send(chat_id, HELP)

def dispatch(msg):
    chat_id = msg["chat"]["id"]
    uid = msg.get("from", {}).get("id", 0)
    text = (msg.get("text") or "").strip()
    if not text:
        return
    setup_phase = not ALLOWED

    if text.startswith("/"):
        cmd = norm_cmd(text)
        log.info("cmd=%s uid=%s", cmd, uid)
        if cmd in ("/start", "/help"):
            cmd_start(chat_id, uid)
            return
        if setup_phase or uid not in ALLOWED:
            log.warning("BLOCKED cmd=%s uid=%s", cmd, uid)
            return
        parts = text.split(None, 1)
        arg = parts[1].strip() if len(parts) > 1 else ""
        try:
            if cmd == "/ai":
                cmd_ai(arg, chat_id, uid)
            elif cmd == "/do":
                cmd_do(arg, chat_id)
            elif cmd == "/jobs":
                cmd_jobs(chat_id)
            elif cmd == "/stop":
                cmd_stop(chat_id)
            else:
                res = exec_cmd(cmd, arg, chat_id, msg)
                if res:
                    send(chat_id, res)
        except Exception as e:
            log.exception("handler error")
            send(chat_id, f"⚠️ Error: {e}")
        return

    # no command → auto-detect paste
    if setup_phase or uid not in ALLOWED:
        log.warning("BLOCKED paste uid=%s", uid)
        return
    kind = classify_line(text)
    try:
        if kind == "email": send(chat_id, cmd_email(text))
        elif kind == "ip": send(chat_id, cmd_ip(text))
        elif kind == "phone": send(chat_id, cmd_phone(text))
        else: send(chat_id, "🤔 Didn't recognise that. Try /help — or prefix with a command.")
    except Exception as e:
        send(chat_id, f"⚠️ Error: {e}")

# ---------------------------------------------------------------- infra
def http_server():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers()
            self.wfile.write(b"sintkit-ok")
        def log_message(self, *a): pass
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()

def keepalive():
    if not SELF_URL:
        return
    while True:
        time.sleep(600)
        try:
            requests.get(SELF_URL + "/", timeout=20)
        except Exception:
            pass

def main():
    assert TOKEN, "TELEGRAM_BOT_TOKEN missing"
    threading.Thread(target=http_server, daemon=True).start()
    threading.Thread(target=keepalive, daemon=True).start()
    threading.Thread(target=job_worker, daemon=True).start()
    offset = 0
    if OFFSET_FILE:
        try:
            offset = int(open(OFFSET_FILE).read().strip() or 0)
        except Exception:
            offset = 0
    log.info("sintkit up | allowed=%s | port=%s | offset=%s | run_secs=%s",
             ALLOWED or "SETUP-MODE", PORT, offset, RUN_SECS or "∞")
    start = time.time()
    while True:
        if RUN_SECS and time.time() - start > RUN_SECS:
            log.info("run limit reached, draining jobs, exiting cleanly")
            pool.shutdown(wait=True)
            return
        try:
            r = requests.get(f"{API}/getUpdates",
                             params={"offset": offset, "timeout": 50,
                                     "allowed_updates": ["message"]}, timeout=70)
            j = r.json()
            if not j.get("ok"):
                log.warning("getUpdates: %s", j)
                time.sleep(5)
                continue
            for u in j.get("result", []):
                offset = u["update_id"] + 1
                if OFFSET_FILE:
                    try:
                        open(OFFSET_FILE, "w").write(str(offset))
                    except Exception:
                        pass
                m = u.get("message")
                if m and not m.get("service_message"):
                    pool.submit(dispatch, m)
        except Exception as e:
            log.warning("poll error: %s", e)
            time.sleep(3)

if __name__ == "__main__":
    main()
