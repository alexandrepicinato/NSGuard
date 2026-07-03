#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${NSG_APP_DIR:-/opt/nsguard}"
SERVER_IP="${NSG_SERVER_IP:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
ADMIN_NAME="${NSG_ADMIN_NAME:-Administrador}"
ADMIN_EMAIL="${NSG_ADMIN_EMAIL:-admin@local}"
ADMIN_PASSWORD="${NSG_ADMIN_PASSWORD:-admin123456}"

if [[ "$EUID" -ne 0 ]]; then
  echo "Execute como root: sudo bash install.sh"
  exit 1
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -z "$SERVER_IP" ]] && SERVER_IP="127.0.0.1"

if [[ ! -d "$SRC_DIR/public" || ! -d "$SRC_DIR/app" ]]; then
  echo "ERRO: execute o install.sh dentro da raiz do pacote NSGuard."
  exit 1
fi

log() { echo -e "\n==> $*"; }

log "NSGuard instalação única para Ubuntu 24.04"
echo "Origem:  $SRC_DIR"
echo "Destino: $APP_DIR"
echo "IP:      $SERVER_IP"

log "Instalando pacotes"
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y \
  nginx \
  curl \
  unzip \
  rsync \
  sqlite3 \
  dnsutils \
  bind9 \
  bind9-utils \
  bind9-dnsutils \
  iptables \
  iptables-persistent \
  netfilter-persistent \
  php8.3-fpm \
  php8.3-cli \
  php8.3-sqlite3 \
  php8.3-curl \
  php8.3-mbstring \
  php8.3-xml

log "Ativando PHP-FPM"
systemctl enable --now php8.3-fpm
systemctl restart php8.3-fpm

PHP_SOCK=""
for sock in /run/php/php8.3-fpm.sock /run/php/php-fpm.sock; do
  if [[ -S "$sock" ]]; then
    PHP_SOCK="$sock"
    break
  fi
done
if [[ -z "$PHP_SOCK" ]]; then
  echo "ERRO: socket PHP-FPM não encontrado em /run/php"
  ls -la /run/php || true
  exit 1
fi
echo "PHP-FPM: $PHP_SOCK"

log "Copiando aplicação"
mkdir -p "$APP_DIR"
rsync -a --delete \
  --exclude='.git' \
  --exclude='*.zip' \
  --exclude='data/*.sqlite' \
  "$SRC_DIR"/ "$APP_DIR"/

log "Removendo scripts antigos, mantendo só install.sh no pacote instalado"
find "$APP_DIR" -maxdepth 3 -type f -name '*.sh' ! -path "$APP_DIR/install.sh" -delete || true
chmod +x "$APP_DIR/install.sh" || true
chmod +x "$APP_DIR/scripts"/*.php 2>/dev/null || true

log "Criando diretórios"
mkdir -p "$APP_DIR/config" "$APP_DIR/data" "$APP_DIR/storage" "$APP_DIR/database"
mkdir -p /etc/bind/nsguard/rpz /etc/bind/nsguard/zones

log "Gerando config.php"
cat > "$APP_DIR/config/config.php" <<PHP
<?php
return [
    'app' => [
        'name' => 'NS Guard Ubuntu 24.04',
        'timezone' => 'America/Sao_Paulo',
    ],
    'paths' => [
        'db' => '${APP_DIR}/data/nsguard.sqlite',
        'bind_root' => '/etc/bind/nsguard',
        'bind_conf' => '/etc/bind/nsguard/nsguard.conf',
        'bind_zones_conf' => '/etc/bind/nsguard/zones.conf',
        'bind_rpz_zone' => '/etc/bind/nsguard/rpz/db.rpz.nsguard',
        'bind_zones_dir' => '/etc/bind/nsguard/zones',
    ],
    'license' => [
        'enabled' => true,
        'fail_closed' => true,
        'cache_ttl_seconds' => 86400,
    ],
    'security' => [
        'session_name' => 'NSGUARDSESSID',
    ],
    'commands' => [
        'apply' => 'sudo -n /usr/local/sbin/nsguard-apply all',
        'apply_dns' => 'sudo -n /usr/local/sbin/nsguard-apply dns',
        'apply_firewall' => 'sudo -n /usr/local/sbin/nsguard-apply firewall',
    ],
];
PHP

log "Inicializando SQLite"
DB_FILE="$APP_DIR/data/nsguard.sqlite"
if [[ ! -f "$DB_FILE" ]]; then
  sqlite3 "$DB_FILE" < "$APP_DIR/database/schema.sql"
fi

sqlite3 "$DB_FILE" <<SQL
INSERT OR IGNORE INTO settings(key,value) VALUES('sinkhole_ip','${SERVER_IP}');
INSERT OR IGNORE INTO settings(key,value) VALUES('redirect_url','http://${SERVER_IP}:89/');
INSERT OR IGNORE INTO settings(key,value) VALUES('license_status','valid');
INSERT OR IGNORE INTO settings(key,value) VALUES('license_checked_at',datetime('now'));
INSERT OR IGNORE INTO settings(key,value) VALUES('license_last_error','Licença local inicial válida');
UPDATE settings SET value='${SERVER_IP}' WHERE key='sinkhole_ip';
UPDATE settings SET value='http://${SERVER_IP}:89/' WHERE key='redirect_url';
UPDATE settings SET value='valid' WHERE key='license_status';
UPDATE settings SET value=datetime('now') WHERE key='license_checked_at';
UPDATE settings SET value='Licença local inicial válida' WHERE key='license_last_error';
INSERT OR IGNORE INTO blocked_domains(domain,category,action,reason,active) VALUES('malicioso.test','malware','redirect','Teste padrão NSGuard',1);
UPDATE blocked_domains SET action='redirect', active=1 WHERE domain='malicioso.test';
SQL

log "Criando admin"
ADMIN_OUT="$(php "$APP_DIR/scripts/create-admin.php" "$ADMIN_NAME" "$ADMIN_EMAIL" "$ADMIN_PASSWORD")"

log "Permissões"
chown -R root:www-data "$APP_DIR"
find "$APP_DIR" -type d -exec chmod 775 {} \;
find "$APP_DIR" -type f -exec chmod 664 {} \;
chmod +x "$APP_DIR/install.sh" || true
chmod +x "$APP_DIR/scripts"/*.php 2>/dev/null || true
chown -R www-data:www-data "$APP_DIR/data" "$APP_DIR/storage" "$APP_DIR/config"
chmod -R ug+rwX "$APP_DIR/data" "$APP_DIR/storage" "$APP_DIR/config"

log "Desativando stub DNS do systemd-resolved para liberar porta 53"
mkdir -p /etc/systemd/resolved.conf.d
cat > /etc/systemd/resolved.conf.d/nsguard-disable-stub.conf <<'CONF'
[Resolve]
DNSStubListener=no
CONF
rm -f /etc/resolv.conf
ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
systemctl restart systemd-resolved || true

log "Detectando serviço BIND"
BIND_SERVICE=""
if systemctl cat named.service >/dev/null 2>&1; then
  BIND_SERVICE="named"
elif systemctl cat bind9.service >/dev/null 2>&1 && ! systemctl cat bind9.service 2>/dev/null | grep -qi '^#.*alias'; then
  BIND_SERVICE="bind9"
else
  BIND_SERVICE="nsguard-bind"
  cat > /etc/systemd/system/nsguard-bind.service <<'UNIT'
[Unit]
Description=NSGuard BIND9 DNS Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bind
Group=bind
ExecStart=/usr/sbin/named -f -u bind
ExecReload=/usr/sbin/rndc reload
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
fi
echo "BIND service: $BIND_SERVICE"

log "Configurando BIND9"
cp -a /etc/bind/named.conf.options /etc/bind/named.conf.options.bak.$(date +%Y%m%d%H%M%S) 2>/dev/null || true
cp -a /etc/bind/named.conf.local /etc/bind/named.conf.local.bak.$(date +%Y%m%d%H%M%S) 2>/dev/null || true

cat > /etc/bind/named.conf.options <<'BINDOPTS'
acl "nsguard_clients" {
    localhost;
    localnets;
    10.0.0.0/8;
    172.16.0.0/12;
    192.168.0.0/16;
};

options {
    directory "/var/cache/bind";

    listen-on port 53 { any; };
    listen-on-v6 port 53 { any; };

    recursion yes;
    allow-query { any; };
    allow-recursion { any; };
    allow-query-cache { any; };

    forwarders {
        1.1.1.1;
        8.8.8.8;
    };

    dnssec-validation auto;
    auth-nxdomain no;

    response-policy {
        zone "rpz.nsguard";
    } break-dnssec yes;
};
BINDOPTS

cat > /etc/bind/named.conf.local <<'BINDLOCAL'
include "/etc/bind/nsguard/nsguard.conf";
BINDLOCAL

touch /etc/bind/nsguard/nsguard.conf /etc/bind/nsguard/zones.conf
chown -R root:bind /etc/bind/nsguard
chmod -R 775 /etc/bind/nsguard

log "Configurando wrapper nsguard-apply"
cat > /usr/local/sbin/nsguard-apply <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec /usr/bin/php "$APP_DIR/scripts/apply.php" "\$@"
EOF
chmod 750 /usr/local/sbin/nsguard-apply
chown root:www-data /usr/local/sbin/nsguard-apply

cat > /etc/sudoers.d/nsguard <<'SUDOERS'
www-data ALL=(root) NOPASSWD: /usr/local/sbin/nsguard-apply, /usr/sbin/rndc reload, /usr/sbin/netfilter-persistent save, /usr/bin/systemctl reload named, /usr/bin/systemctl restart named, /usr/bin/systemctl reload nsguard-bind, /usr/bin/systemctl restart nsguard-bind, /usr/bin/systemctl reload bind9, /usr/bin/systemctl restart bind9
SUDOERS
chmod 440 /etc/sudoers.d/nsguard
visudo -cf /etc/sudoers.d/nsguard

log "Gerando DNS/RPZ inicial"
/usr/local/sbin/nsguard-apply dns

log "Ativando serviço BIND"
if [[ "$BIND_SERVICE" == "named" ]]; then
  systemctl enable --now named.service || true
  systemctl restart named.service
elif [[ "$BIND_SERVICE" == "bind9" ]]; then
  systemctl start bind9.service || true
  systemctl restart bind9.service || true
else
  systemctl enable --now nsguard-bind.service
  systemctl restart nsguard-bind.service
fi

log "Aplicando firewall NSGuard"
/usr/local/sbin/nsguard-apply firewall || true

log "Configurando Nginx 80/8087/89"
cp -f "$APP_DIR/nginx/nsguard.conf" /etc/nginx/sites-available/nsguard.conf
sed -i "s#__APP_DIR__#${APP_DIR}#g" /etc/nginx/sites-available/nsguard.conf
sed -i "s#__PHP_FPM_SOCK__#${PHP_SOCK}#g" /etc/nginx/sites-available/nsguard.conf
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/nsguard.conf /etc/nginx/sites-enabled/nsguard.conf
nginx -t
systemctl enable --now nginx
systemctl restart nginx
systemctl restart php8.3-fpm

log "Liberando UFW se ativo"
if command -v ufw >/dev/null 2>&1; then
  ufw allow 53/tcp || true
  ufw allow 53/udp || true
  ufw allow 80/tcp || true
  ufw allow 89/tcp || true
  ufw allow 8087/tcp || true
fi

log "Testes finais"
echo "Portas:"
ss -lntup | egrep ':53|:80|:8087|:89' || true

echo "HTTP admin:"
curl -I --max-time 5 "http://127.0.0.1:8087/admin/" || true

echo "HTTP banner:"
curl -I --max-time 5 "http://127.0.0.1:89/" || true

echo "HTTP redirect com Host malicioso.test:"
curl -I --max-time 5 -H 'Host: malicioso.test' "http://127.0.0.1:80/" || true

echo "DNS malicioso.test local:"
dig @127.0.0.1 malicioso.test A +short || true

echo
cat <<EOF
============================================================
NSGuard instalado com sucesso.
============================================================
Admin:    http://${SERVER_IP}:8087/admin/
Banner:   http://${SERVER_IP}:89/
Redirect: http://${SERVER_IP}:80/
DNS/NS:   ${SERVER_IP}:53 TCP/UDP

${ADMIN_OUT}

Teste no Windows:
  ipconfig /flushdns
  nslookup malicioso.test ${SERVER_IP}
============================================================
EOF
