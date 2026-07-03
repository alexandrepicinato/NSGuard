cat > seed-blocklists-nsguard.sh <<'SH'
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/opt/nsguard"
DB_FILE="$APP_DIR/database/nsguard.sqlite"
IMPORT_LIMIT="${IMPORT_LIMIT:-50000}"

if [[ "$EUID" -ne 0 ]]; then
  echo "Execute como root:"
  echo "sudo bash seed-blocklists-nsguard.sh"
  exit 1
fi

echo "==> Instalando dependências"
apt-get update
apt-get install -y sqlite3 python3 curl

if [[ ! -d "$APP_DIR" ]]; then
  echo "ERRO: não encontrei $APP_DIR"
  exit 1
fi

mkdir -p "$APP_DIR/database" "$APP_DIR/storage/blocklists"
touch "$DB_FILE"

cat > /tmp/nsguard_seed_blocklists.py <<'PY'
#!/usr/bin/env python3
import os
import re
import sqlite3
import urllib.request
from urllib.error import URLError, HTTPError

DB_FILE = "/opt/nsguard/database/nsguard.sqlite"
STORE_DIR = "/opt/nsguard/storage/blocklists"
IMPORT_LIMIT = int(os.environ.get("IMPORT_LIMIT", "50000"))

SOURCES = [
    {
        "name": "StevenBlack hosts",
        "category": "ads_malware",
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "type": "hosts",
    },
    {
        "name": "URLhaus malware hostfile",
        "category": "malware",
        "url": "https://urlhaus.abuse.ch/downloads/hostfile/",
        "type": "hosts",
    },
    {
        "name": "AdGuard DNS filter",
        "category": "ads_tracking",
        "url": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        "type": "adguard",
    },
]

MANUAL_DOMAINS = {
    "ads": [
        "doubleclick.net",
        "googleadservices.com",
        "googlesyndication.com",
        "googletagservices.com",
        "adservice.google.com",
        "ads.google.com",
        "pagead2.googlesyndication.com",
        "securepubads.g.doubleclick.net",
        "adnxs.com",
        "adsrvr.org",
        "rubiconproject.com",
        "openx.net",
        "pubmatic.com",
        "criteo.com",
        "criteo.net",
        "taboola.com",
        "outbrain.com",
        "mgid.com",
        "revcontent.com",
        "zedo.com",
        "yieldmo.com",
        "sharethrough.com",
        "smartadserver.com",
        "lijit.com",
        "media.net",
        "contextweb.com",
        "advertising.com",
        "adsystem.com",
        "scorecardresearch.com",
        "moatads.com",
        "adsafeprotected.com",
        "serving-sys.com",
        "2mdn.net",
        "adform.net",
        "adroll.com",
        "bidswitch.net",
        "casalemedia.com",
        "rlcdn.com",
        "mathtag.com",
        "turn.com",
        "yieldmanager.com",
        "zedo.com",
    ],
    "tracking": [
        "google-analytics.com",
        "googletagmanager.com",
        "analytics.google.com",
        "facebook.net",
        "connect.facebook.net",
        "facebook.com/tr",
        "pixel.facebook.com",
        "analytics.twitter.com",
        "ads-twitter.com",
        "bat.bing.com",
        "clarity.ms",
        "hotjar.com",
        "hotjar.io",
        "mixpanel.com",
        "segment.io",
        "segment.com",
        "amplitude.com",
        "fullstory.com",
        "mouseflow.com",
        "newrelic.com",
        "nr-data.net",
        "datadoghq-browser-agent.com",
        "sentry.io",
        "quantserve.com",
        "quantcount.com",
        "statcounter.com",
        "yandex.ru",
        "mc.yandex.ru",
    ],
    "malware": [
        "malicioso.test",
        "malware.test",
        "phishing.test",
        "badware.test",
        "virus.test",
        "trojan.test",
        "botnet.test",
        "exploit.test",
        "ransomware.test",
        "command-and-control.test",
    ],
    "scam": [
        "free-prize.test",
        "login-update.test",
        "account-verify.test",
        "security-alert.test",
        "banking-confirm.test",
    ],
}

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}\.?$",
    re.IGNORECASE,
)

def normalize_domain(domain: str):
    domain = domain.strip().lower()
    domain = domain.replace("\r", "").replace("\n", "")
    domain = domain.strip(".")
    domain = domain.replace("*.", "")
    domain = domain.replace("||", "")
    domain = domain.split("^")[0]
    domain = domain.split("/")[0]
    domain = domain.split(":")[0]

    if not domain:
        return None

    if domain in {"localhost", "local", "broadcasthost"}:
        return None

    if domain.startswith("#") or domain.startswith("!"):
        return None

    if re.match(r"^\d+\.\d+\.\d+\.\d+$", domain):
        return None

    if not DOMAIN_RE.match(domain):
        return None

    return domain

def extract_from_hosts(text: str):
    domains = set()

    for raw in text.splitlines():
        line = raw.strip()

        if not line or line.startswith("#"):
            continue

        line = line.split("#", 1)[0].strip()

        parts = line.split()

        if len(parts) >= 2 and parts[0] in {"0.0.0.0", "127.0.0.1", "::1"}:
            for part in parts[1:]:
                domain = normalize_domain(part)
                if domain:
                    domains.add(domain)
        elif len(parts) == 1:
            domain = normalize_domain(parts[0])
            if domain:
                domains.add(domain)

    return domains

def extract_from_adguard(text: str):
    domains = set()

    for raw in text.splitlines():
        line = raw.strip()

        if not line or line.startswith("!") or line.startswith("#"):
            continue

        if line.startswith("@@"):
            continue

        # Formato comum: ||example.com^
        if line.startswith("||"):
            item = line[2:]
            item = item.split("^")[0]
            item = item.split("$")[0]
            item = item.replace("*.", "")
            domain = normalize_domain(item)
            if domain:
                domains.add(domain)
            continue

        # Formato comum: |http://example.com/
        line2 = line
        line2 = line2.replace("http://", "").replace("https://", "")
        line2 = line2.strip("|")
        line2 = line2.split("/")[0]
        line2 = line2.split("^")[0]
        line2 = line2.split("$")[0]
        domain = normalize_domain(line2)
        if domain:
            domains.add(domain)

    return domains

def download_source(source):
    print(f"==> Baixando {source['name']}")
    req = urllib.request.Request(
        source["url"],
        headers={"User-Agent": "NSGuard-Blocklist-Importer/1.0"},
    )

    try:
        with urllib.request.urlopen(req, timeout=35) as resp:
            raw = resp.read()
            text = raw.decode("utf-8", errors="ignore")
            return text
    except (URLError, HTTPError, TimeoutError) as e:
        print(f"AVISO: falha ao baixar {source['name']}: {e}")
        return ""

def ensure_schema(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS blocked_domains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL UNIQUE,
            category TEXT DEFAULT 'malware',
            action TEXT DEFAULT 'redirect',
            reason TEXT,
            active INTEGER NOT NULL DEFAULT 1,
            hits INTEGER NOT NULL DEFAULT 0,
            last_hit_at TEXT,
            created_by INTEGER,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS blocklist_imports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_name TEXT NOT NULL,
            source_url TEXT,
            category TEXT,
            imported_count INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()

def get_columns(conn, table):
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {row[1] for row in rows}

def insert_domain(conn, domain, category, reason):
    cols = get_columns(conn, "blocked_domains")

    data = {
        "domain": domain,
        "category": category,
        "action": "redirect",
        "reason": reason,
        "active": 1,
    }

    usable = {k: v for k, v in data.items() if k in cols}

    if not usable:
        return False

    keys = list(usable.keys())
    placeholders = ", ".join("?" for _ in keys)
    fields = ", ".join(keys)

    sql = f"INSERT OR IGNORE INTO blocked_domains ({fields}) VALUES ({placeholders})"
    conn.execute(sql, [usable[k] for k in keys])

    update_parts = []
    update_values = []

    if "active" in cols:
        update_parts.append("active = 1")
    if "action" in cols:
        update_parts.append("action = 'redirect'")
    if "category" in cols:
        update_parts.append("category = ?")
        update_values.append(category)
    if "reason" in cols:
        update_parts.append("reason = ?")
        update_values.append(reason)
    if "updated_at" in cols:
        update_parts.append("updated_at = CURRENT_TIMESTAMP")

    if update_parts:
        update_values.append(domain)
        conn.execute(
            f"UPDATE blocked_domains SET {', '.join(update_parts)} WHERE domain = ?",
            update_values
        )

    return True

def main():
    os.makedirs(STORE_DIR, exist_ok=True)

    conn = sqlite3.connect(DB_FILE)
    ensure_schema(conn)

    total = 0

    print("==> Inserindo lista manual inicial")

    for category, domains in MANUAL_DOMAINS.items():
        for item in domains:
            domain = normalize_domain(item)
            if domain:
                insert_domain(conn, domain, category, "Lista manual padrão NSGuard")
                total += 1

    conn.commit()

    for source in SOURCES:
        text = download_source(source)

        if not text:
            continue

        filename = re.sub(r"[^a-zA-Z0-9_.-]+", "_", source["name"].lower()) + ".txt"
        path = os.path.join(STORE_DIR, filename)

        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

        if source["type"] == "hosts":
            domains = extract_from_hosts(text)
        elif source["type"] == "adguard":
            domains = extract_from_adguard(text)
        else:
            domains = set()

        domains = sorted(domains)

        if IMPORT_LIMIT > 0:
            domains = domains[:IMPORT_LIMIT]

        count = 0

        for domain in domains:
            if insert_domain(conn, domain, source["category"], f"Importado de {source['name']}"):
                count += 1

        conn.execute(
            "INSERT INTO blocklist_imports(source_name, source_url, category, imported_count) VALUES (?, ?, ?, ?)",
            (source["name"], source["url"], source["category"], count),
        )

        conn.commit()

        print(f"Importado {count} domínios de {source['name']}")
        total += count

    conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES('blocklist_last_import', datetime('now'))")
    conn.execute("UPDATE settings SET value = datetime('now'), updated_at = CURRENT_TIMESTAMP WHERE key = 'blocklist_last_import'")
    conn.commit()

    active_count = conn.execute("SELECT COUNT(*) FROM blocked_domains WHERE active = 1").fetchone()[0]
    print(f"==> Total processado nesta execução: {total}")
    print(f"==> Total ativo no banco: {active_count}")

    conn.close()

if __name__ == "__main__":
    main()
PY

chmod +x /tmp/nsguard_seed_blocklists.py

echo "==> Importando domínios para o banco"
IMPORT_LIMIT="$IMPORT_LIMIT" python3 /tmp/nsguard_seed_blocklists.py

echo "==> Permissões"
chown -R www-data:www-data "$APP_DIR/database" "$APP_DIR/storage" 2>/dev/null || true
chmod -R ug+rwX "$APP_DIR/database" "$APP_DIR/storage" 2>/dev/null || true

echo "==> Amostra do banco"
sqlite3 "$DB_FILE" "SELECT category, COUNT(*) FROM blocked_domains WHERE active=1 GROUP BY category ORDER BY COUNT(*) DESC;"

echo
echo "==> Tentando reaplicar RPZ/firewall pelo NSGuard"
if [[ -x /usr/local/sbin/nsguard-apply ]]; then
  /usr/local/sbin/nsguard-apply || true
elif [[ -f "$APP_DIR/scripts/apply.php" ]]; then
  php "$APP_DIR/scripts/apply.php" || true
else
  echo "AVISO: não encontrei nsguard-apply nem scripts/apply.php."
  echo "Os domínios foram salvos no banco, mas talvez seja necessário aplicar/recarregar o DNS pelo painel."
fi

echo
echo "Concluído."
echo "Banco: $DB_FILE"
echo "Para consultar:"
echo "sqlite3 $DB_FILE \"SELECT domain, category, active FROM blocked_domains LIMIT 20;\""
SH

sudo bash seed-blocklists-nsguard.sh
