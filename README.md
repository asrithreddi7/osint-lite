# SintKit 🧭

Personal single-user OSINT Telegram bot. **Private, free, keyless sources only.**

- Bot: [@sintkit_bot](https://t.me/sintkit_bot)
- Hosted: free HF Space (Docker) + GitHub Actions keepalive
- Locked to one Telegram user ID (`ALLOWED_USERS` secret) — nobody else gets a reply
- No persistence, no query logging, no mirrors, no payments

## Commands

| Command | Sources |
|---|---|
| `/email` | MX (dnspython), disposable blocklist, Gravatar, emailrep.io (breach refs) |
| `/phone` | Google `phonenumbers` offline: validity, carrier, line type, region, timezone |
| `/user` | maigret (2000+ sites) + GitHub + Reddit + Telegram |
| `/pass` | HIBP password range (k-anonymity — password never sent) |
| `/ip` | ip-api.com (v4) / ipapi.co (v6): geo, ISP, ASN, hosting, proxy |
| `/vin` | NHTSA vPIC decode |
| `/site` | DNS, crt.sh subdomains, Wayback first/nearest snapshot |
| `/tg` | Telegram getChat/getChatMemberCount (+ t.me/s fallback) |
| `/find` | Wikipedia + GitHub search + DuckDuckGo instant answer |
| `/mass` | reply to a .txt (≤20 lines) — each line auto-classified |

Paste an email / IP / phone with no command — it auto-detects.

## Deploy

- `Dockerfile` → HF Space `asrithreddi/sintkit` (secrets: `TELEGRAM_BOT_TOKEN`, `ALLOWED_USERS`, `SELF_URL`)
- `.github/workflows/keepalive.yml` → pings the Space every 10 min, restarts if dead (secret: `HF_TOKEN`)

## Legal

Only public/legit sources. No breach-database lookups of personal data (name/address/passport) — that's the line this bot does not cross.
