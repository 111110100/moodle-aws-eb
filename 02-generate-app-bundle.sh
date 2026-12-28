#!/usr/bin/env bash
# ==============================================================================
# 02-generate-app-bundle.sh
# Generates clean, environment-agnostic Elastic Beanstalk, Nginx, PHP, hook,
# config.php, and GitHub Actions OIDC workflow files for Moodle 5.2
# (MOODLE_502_STABLE) on Amazon Linux 2023 / PHP 8.3.
#
# Zero AWS mutations. Zero envsubst. Zero hardcoded secrets/endpoints.
# Zero web-exposed sys-test.php. Safe to commit directly to Git.
# ==============================================================================
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
OUT_DIR="./app-bundle"
TARGET_BRANCH="MOODLE_502_STABLE"
FORCE=0
ALLOW_EMPTY_LOCAL_CA=0

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME [options]

Options:
  --out DIR               Output directory (default: ./app-bundle)
  --branch BRANCH         Target deploy branch for documentation (default: MOODLE_502_STABLE)
  --force                 Overwrite existing files inside --out
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) OUT_DIR="$2"; shift 2 ;;
        --branch) TARGET_BRANCH="$2"; shift 2 ;;
        --force) FORCE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [[ -e "$OUT_DIR" && -n "$(ls -A "$OUT_DIR" 2>/dev/null || true)" && "$FORCE" -ne 1 ]]; then
    echo "ERROR: '$OUT_DIR' is not empty. Pass --force to overwrite." >&2
    exit 1
fi

mkdir -p \
    "$OUT_DIR/.ebextensions" \
    "$OUT_DIR/.platform/nginx/conf.d/elasticbeanstalk" \
    "$OUT_DIR/.platform/hooks/predeploy" \
    "$OUT_DIR/.platform/hooks/postdeploy" \
    "$OUT_DIR/.platform/confighooks/predeploy" \
    "$OUT_DIR/.platform/confighooks/postdeploy" \
    "$OUT_DIR/.github/workflows"

echo "Generating Moodle Elastic Beanstalk bundle in: $OUT_DIR"

# ------------------------------------------------------------------------------
# .ebextensions/00-environment.config
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.ebextensions/00-environment.config"
option_settings:
  aws:elasticbeanstalk:command:
    Timeout: 1800
  aws:elasticbeanstalk:environment:proxy:
    ProxyServer: nginx
  aws:autoscaling:launchconfiguration:
    DisableIMDSv1: "true"
  aws:elasticbeanstalk:healthreporting:system:
    ConfigDocument: '{"Version":1,"Rules":{"Environment":{"ELB":{"ELBRequests4xx":{"Enabled":false}},"Application":{"ApplicationRequests4xx":{"Enabled":false}}}}}'
  aws:elbv2:loadbalancer:
    IdleTimeout: 300
EOF

# ------------------------------------------------------------------------------
# .ebextensions/01-efs-mount.config
# Resolves MOODLE_EFS_ID at boot via get-config (environment-agnostic repo!)
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.ebextensions/01-efs-mount.config"
packages:
  yum:
    amazon-efs-utils: []

commands:
  01_mount_efs:
    command: |
      set -euo pipefail
      EFS_ID="$(/opt/elasticbeanstalk/bin/get-config environment -k MOODLE_EFS_ID)"
      if [[ -z "$EFS_ID" || "$EFS_ID" == "None" || ! "$EFS_ID" =~ ^fs-[0-9a-f]+$ ]]; then
        echo "ERROR: Valid MOODLE_EFS_ID environment property is required." >&2
        exit 1
      fi
      mkdir -p /mnt/moodledata
      if ! grep -q " /mnt/moodledata " /etc/fstab; then
        echo "${EFS_ID}:/ /mnt/moodledata efs _netdev,tls 0 0" >> /etc/fstab
      fi
      mount -t efs -o tls,_netdev "${EFS_ID}:/" /mnt/moodledata
      if [[ "$(stat -c '%U:%G' /mnt/moodledata)" != "webapp:webapp" ]]; then
        chown webapp:webapp /mnt/moodledata
        chmod 2775 /mnt/moodledata
      fi
    test: "! mountpoint -q /mnt/moodledata"
EOF

# ------------------------------------------------------------------------------
# .ebextensions/02-php-settings.config
# Aligned 300s timeouts across PHP, PHP-FPM, Nginx, and ALB
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.ebextensions/02-php-settings.config"
packages:
  yum:
    php8.3-pecl-redis6: []
    php8.3-sodium: []
    php8.3-gd: []
    php8.3-intl: []
    php8.3-mbstring: []
    php8.3-xml: []
    php8.3-soap: []
    php8.3-opcache: []
    php8.3-zip: []
    ghostscript: []

files:
  "/etc/php.d/zzz-moodle.ini":
    mode: "000644"
    owner: root
    group: root
    content: |
      display_errors = Off
      log_errors = On
      upload_max_filesize = 128M
      post_max_size = 128M
      max_execution_time = 300
      default_socket_timeout = 300
      max_input_vars = 5000
      memory_limit = 512M
      opcache.enable = 1

  "/etc/php.d/zzz-security-hardening.ini":
    mode: "000644"
    owner: root
    group: root
    content: |
      expose_php = Off

  "/etc/php-fpm.d/zz-moodle.conf":
    mode: "000644"
    owner: root
    group: root
    content: |
      [www]
      php_admin_value[max_input_vars] = 5000
      php_admin_value[upload_max_filesize] = 128M
      php_admin_value[post_max_size] = 128M
      php_admin_value[max_execution_time] = 300
      php_admin_value[default_socket_timeout] = 300
      php_admin_value[memory_limit] = 512M
      php_admin_flag[display_errors] = off
      php_admin_flag[log_errors] = on
      request_terminate_timeout = 300

  "/etc/tmpfiles.d/php-fpm.conf":
    mode: "000644"
    owner: root
    group: root
    content: |
      d /var/log/php-fpm 0755 webapp webapp -

commands:
  01_create_log_dir:
    command: "mkdir -p /var/log/php-fpm && chown -R webapp:webapp /var/log/php-fpm"
  02_cleanup_legacy_ini:
    command: "rm -f /etc/php.d/99-moodle.ini /etc/php.d/99-security-hardening.ini"
EOF

# ------------------------------------------------------------------------------
# .ebextensions/03-rds-ca-bundle.config
# Installs AWS RDS global CA bundle + refreshes AL2023 trust store for Redis TLS
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.ebextensions/03-rds-ca-bundle.config"
commands:
  01_install_rds_ca_bundle:
    command: |
      set -euo pipefail
      mkdir -p /etc/pki/rds
      TMP_PEM="$(mktemp)"
      trap 'rm -f "$TMP_PEM"' EXIT
      curl -fsSL --max-time 20 "https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem" -o "$TMP_PEM"
      grep -q "BEGIN CERTIFICATE" "$TMP_PEM"
      install -o root -g root -m 0644 "$TMP_PEM" /etc/pki/rds/global-bundle.pem
      update-ca-trust extract
    test: "[ ! -s /etc/pki/rds/global-bundle.pem ]"
EOF

# ------------------------------------------------------------------------------
# .ebextensions/04-cron.config
# Uses EFS flock -n so only one node runs cron per tick across 2-10 instances
# (in addition to Moodle's internal DB task locking).
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.ebextensions/04-cron.config"
files:
  "/usr/local/bin/moodle-cron.sh":
    mode: "000755"
    owner: root
    group: root
    content: |
      #!/usr/bin/env bash
      set -euo pipefail

      if [[ -x /opt/elasticbeanstalk/bin/get-config ]]; then
        eval "$(
          /opt/elasticbeanstalk/bin/get-config environment | python3 -c '
      import json, re, shlex, sys
      for k, v in json.load(sys.stdin).items():
          if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
              print(f"export {k}={shlex.quote(str(v))}")
      '
        )"
      elif [[ -f /opt/elasticbeanstalk/deployment/env ]]; then
        set -a
        # shellcheck disable=SC1091
        source /opt/elasticbeanstalk/deployment/env
        set +a
      fi

      LOCK_FILE="/mnt/moodledata/.moodle-cron.lock"
      mountpoint -q /mnt/moodledata || exit 0

      exec flock -n -E 0 "$LOCK_FILE" sudo -u webapp env \
        MOODLE_DB_HOST="${MOODLE_DB_HOST:-}" \
        MOODLE_DB_NAME="${MOODLE_DB_NAME:-}" \
        MOODLE_DB_USER="${MOODLE_DB_USER:-}" \
        MOODLE_DB_PASS="${MOODLE_DB_PASS:-}" \
        MOODLE_DB_SSL_MODE="${MOODLE_DB_SSL_MODE:-verify-full}" \
        MOODLE_WWWROOT="${MOODLE_WWWROOT:-}" \
        MOODLE_REDIS_HOST="${MOODLE_REDIS_HOST:-}" \
        MOODLE_REDIS_AUTH="${MOODLE_REDIS_AUTH:-}" \
        /usr/bin/php /var/app/current/admin/cli/cron.php

  "/etc/cron.d/moodle":
    mode: "000644"
    owner: root
    group: root
    content: |
      * * * * * root /usr/local/bin/moodle-cron.sh 2>&1 | logger -t moodle-cron
EOF

# ------------------------------------------------------------------------------
# .ebextensions/05-document-root.config
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.ebextensions/05-document-root.config"
option_settings:
  aws:elasticbeanstalk:container:php:phpini:
    document_root: /public
EOF

# ------------------------------------------------------------------------------
# .ebextensions/05-ssl-backend.config (no envsubst, guarded by test:)
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.ebextensions/05-ssl-backend.config"
packages:
  yum:
    openssl: []

commands:
  01_generate_ssl:
    command: |
      set -euo pipefail
      mkdir -p /etc/pki/tls/certs /etc/pki/tls/private
      openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
        -keyout /etc/pki/tls/private/internal.key \
        -out /etc/pki/tls/certs/internal.crt \
        -subj "/CN=internal"
      chmod 600 /etc/pki/tls/private/internal.key
      chmod 644 /etc/pki/tls/certs/internal.crt
    test: "[ ! -f /etc/pki/tls/certs/internal.crt ] || [ ! -f /etc/pki/tls/private/internal.key ]"
EOF

# ------------------------------------------------------------------------------
# .ebextensions/06-services.config
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.ebextensions/06-services.config"
services:
  systemd:
    php-fpm:
      enabled: "true"
      ensureRunning: "true"
    nginx:
      enabled: "true"
      ensureRunning: "true"
EOF

# ------------------------------------------------------------------------------
# .ebextensions/07-systemd-recovery.config
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.ebextensions/07-systemd-recovery.config"
files:
  "/etc/systemd/system/nginx.service.d/override.conf":
    mode: "000644"
    owner: root
    group: root
    content: |
      [Service]
      Restart=always
      RestartSec=5s

  "/etc/systemd/system/php-fpm.service.d/override.conf":
    mode: "000644"
    owner: root
    group: root
    content: |
      [Service]
      Restart=always
      RestartSec=5s

commands:
  01_reload_systemd:
    command: "systemctl daemon-reload"
EOF

# ------------------------------------------------------------------------------
# Nginx configuration (static; VPC CIDR injected at runtime via 00_real_ip.sh)
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.platform/nginx/conf.d/elasticbeanstalk/moodle.conf"
# Trust AWS ALB proxy headers (VPC CIDR written dynamically by postdeploy/00_real_ip.sh)
set_real_ip_from 10.0.0.0/8;
real_ip_header CF-Connecting-IP;

# Block diagnostics scripts if accidentally deployed
location = /sys-test.php {
    deny all;
    return 404;
}

# Block hidden files/directories except ACME/well-known
location ~ /\.(?!well-known).* {
    deny all;
    return 404;
}

# Block Moodle internal/system directories
location ~ ^/(?:temp|local/codechecker)/ {
    deny all;
    return 404;
}

# Block sensitive repository/metadata files
location ~ (/vendor/|/node_modules/|composer\.json|/readme|/README|readme\.txt|/upgrade\.txt|/UPGRADING\.md|db/install\.xml|/fixtures/|/behat/|phpunit\.xml|\.lock|environment\.xml) {
    deny all;
    return 404;
}

# Moodle 5.2 routing engine fallback
location / {
    try_files $uri $uri/ /r.php$is_args$args;
}
EOF

cat <<'EOF' > "$OUT_DIR/.platform/nginx/conf.d/https.conf"
server {
    listen 443 ssl;
    server_name localhost;

    ssl_certificate /etc/pki/tls/certs/internal.crt;
    ssl_certificate_key /etc/pki/tls/private/internal.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    include conf.d/elasticbeanstalk/*.conf;
}
EOF

cat <<'EOF' > "$OUT_DIR/.platform/nginx/conf.d/elasticbeanstalk/php.conf"
root /var/www/html/public;
index index.php index.html index.htm;

location ~ \.(php|phar)(/.*)?$ {
    fastcgi_split_path_info ^(.+\.(?:php|phar))(/.*)$;

    set $path_info $fastcgi_path_info;
    try_files $fastcgi_script_name $fastcgi_script_name/ /r.php$is_args$args;

    fastcgi_intercept_errors on;
    fastcgi_index  index.php;

    fastcgi_param  QUERY_STRING       $query_string;
    fastcgi_param  REQUEST_METHOD     $request_method;
    fastcgi_param  CONTENT_TYPE       $content_type;
    fastcgi_param  CONTENT_LENGTH     $content_length;

    fastcgi_param  SCRIPT_NAME        $fastcgi_script_name;
    fastcgi_param  REQUEST_URI        $request_uri;
    fastcgi_param  DOCUMENT_URI       $document_uri;
    fastcgi_param  DOCUMENT_ROOT      $document_root;
    fastcgi_param  SERVER_PROTOCOL    $server_protocol;
    fastcgi_param  REQUEST_SCHEME     $scheme;
    fastcgi_param  HTTPS              $https if_not_empty;

    fastcgi_param  GATEWAY_INTERFACE  CGI/1.1;
    fastcgi_param  SERVER_SOFTWARE    nginx/$nginx_version;

    fastcgi_param  REMOTE_ADDR        $remote_addr;
    fastcgi_param  REMOTE_PORT        $remote_port;
    fastcgi_param  SERVER_ADDR        $server_addr;
    fastcgi_param  SERVER_PORT        $server_port;
    fastcgi_param  SERVER_NAME        $server_name;
    fastcgi_param  REDIRECT_STATUS    200;

    fastcgi_param  SCRIPT_FILENAME    $document_root$fastcgi_script_name;
    fastcgi_param  PATH_INFO          $path_info;
    fastcgi_pass   unix:/run/php-fpm/www.sock;
}
EOF

cat <<'EOF' > "$OUT_DIR/.platform/nginx/conf.d/99-moodle-limits.conf"
types_hash_max_size 4096;
types_hash_bucket_size 128;

fastcgi_buffer_size 64k;
fastcgi_buffers 32 32k;
fastcgi_busy_buffers_size 128k;
fastcgi_max_temp_file_size 0;

client_max_body_size 128M;
client_body_buffer_size 1m;
client_body_timeout 300;
client_header_timeout 300;
EOF

cat <<'EOF' > "$OUT_DIR/.platform/nginx/conf.d/elasticbeanstalk/02-timeouts.conf"
fastcgi_connect_timeout 300;
fastcgi_send_timeout 300;
fastcgi_read_timeout 300;
proxy_connect_timeout 300;
proxy_send_timeout 300;
proxy_read_timeout 300;
send_timeout 300;
EOF

cat <<'EOF' > "$OUT_DIR/.platform/nginx/conf.d/elasticbeanstalk/01-security-headers.conf"
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header X-Frame-Options "SAMEORIGIN" always;
add_header Content-Security-Policy-Report-Only "default-src 'self' https: data: blob: 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'self'; object-src 'none'; base-uri 'self';" always;
EOF

# ------------------------------------------------------------------------------
# Platform Hooks (predeploy / postdeploy)
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.platform/hooks/predeploy/01_ssl_cert.sh"
#!/usr/bin/env bash
set -euo pipefail

CERT_DIR="/etc/pki/tls/certs"
KEY_DIR="/etc/pki/tls/private"
CERT_FILE="${CERT_DIR}/internal.crt"
KEY_FILE="${KEY_DIR}/internal.key"

mkdir -p "$CERT_DIR" "$KEY_DIR"

if [[ ! -f "$CERT_FILE" || ! -f "$KEY_FILE" ]]; then
    SSL_SUBJ="/CN=internal"
    if [[ -x /opt/elasticbeanstalk/bin/get-config ]]; then
        SSL_COUNTRY="$(/opt/elasticbeanstalk/bin/get-config environment -k SSL_COUNTRY 2>/dev/null || true)"
        SSL_ORG="$(/opt/elasticbeanstalk/bin/get-config environment -k SSL_ORG 2>/dev/null || true)"
        [[ -n "${SSL_ORG:-}" ]] && SSL_SUBJ="${SSL_SUBJ}/O=${SSL_ORG}"
        [[ -n "${SSL_COUNTRY:-}" ]] && SSL_SUBJ="${SSL_SUBJ}/C=${SSL_COUNTRY}"
    fi
    openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
        -keyout "$KEY_FILE" \
        -out "$CERT_FILE" \
        -subj "$SSL_SUBJ"
    chmod 600 "$KEY_FILE"
    chmod 644 "$CERT_FILE"
fi
EOF

cat <<'EOF' > "$OUT_DIR/.platform/hooks/predeploy/02_immutable_permission.sh"
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/var/app/staging"

echo "Setting immutable application permissions on $APP_DIR..."
chown -R root:root "$APP_DIR"
find "$APP_DIR" -type d -exec chmod 755 {} +
# Preserve executable bits on Elastic Beanstalk platform/confighook scripts
find "$APP_DIR" -type f \
    -not -path "$APP_DIR/.platform/hooks/*" \
    -not -path "$APP_DIR/.platform/confighooks/*" \
    -exec chmod 644 {} +

# Ensure web-exposed diagnostics script is never left inside app root/public
rm -f "$APP_DIR/sys-test.php" "$APP_DIR/public/sys-test.php"
echo "Permissions hardened successfully."
EOF

cat <<'EOF' > "$OUT_DIR/.platform/hooks/postdeploy/00_real_ip.sh"
#!/usr/bin/env bash
set -euo pipefail

OUT_FILE="/etc/nginx/conf.d/elasticbeanstalk/00-real-ip.conf"
TOKEN="$(curl -fsS --max-time 2 -X PUT "http://169.254.169.254/latest/api/token" \
    -H "X-aws-ec2-metadata-token-ttl-seconds: 60" || true)"

if [[ -n "$TOKEN" ]]; then
    MAC="$(curl -fsS --max-time 2 -H "X-aws-ec2-metadata-token: $TOKEN" \
        "http://169.254.169.254/latest/meta-data/network/interfaces/macs/" | head -n1 | tr -d '/' || true)"
    if [[ -n "$MAC" ]]; then
        VPC_CIDR="$(curl -fsS --max-time 2 -H "X-aws-ec2-metadata-token: $TOKEN" \
            "http://169.254.169.254/latest/meta-data/network/interfaces/macs/${MAC}/vpc-ipv4-cidr-block" || true)"
        if [[ "$VPC_CIDR" =~ ^[0-9.]+/[0-9]+$ ]]; then
            echo "set_real_ip_from ${VPC_CIDR};" > "$OUT_FILE"
            chmod 644 "$OUT_FILE"
        fi
    fi
fi
EOF

cat <<'EOF' > "$OUT_DIR/.platform/hooks/postdeploy/01_reload_nginx.sh"
#!/usr/bin/env bash
set -euo pipefail

PID_FILE="/run/nginx.pid"

echo "[Post-Deploy] Validating Nginx configuration..."
nginx -t

PID="$(tr -d '[:space:]' < "$PID_FILE" 2>/dev/null || true)"
if systemctl is-active --quiet nginx && [[ "$PID" =~ ^[0-9]+$ ]] && kill -0 "$PID" 2>/dev/null; then
    echo "[Post-Deploy] Reloading active Nginx (PID $PID)..."
    systemctl reload nginx
else
    echo "[Post-Deploy] Recovering Nginx via clean restart..."
    rm -f "$PID_FILE"
    if pgrep -f "nginx: master process" >/dev/null 2>&1; then
        pkill -QUIT -f "nginx: master process" || true
        for _ in $(seq 1 10); do
            pgrep -f "nginx: master process" >/dev/null 2>&1 || break
            sleep 0.5
        done
    fi
    systemctl restart nginx
fi
EOF

cat <<'EOF' > "$OUT_DIR/.platform/hooks/postdeploy/10_moodle_upgrade.sh"
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/var/app/current"
LOCAL_CACHE_DIR="/tmp/moodle-localcache"
LOCK_FILE="/mnt/moodledata/.moodle-upgrade.lock"
MAINTENANCE_ACTIVE=0

# Load EB environment properties safely
if [[ -x /opt/elasticbeanstalk/bin/get-config ]]; then
    eval "$(
        /opt/elasticbeanstalk/bin/get-config environment | python3 -c '
import json, re, shlex, sys
for k, v in json.load(sys.stdin).items():
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
        print(f"export {k}={shlex.quote(str(v))}")
'
    )"
elif [[ -f /opt/elasticbeanstalk/deployment/env ]]; then
    set -a
    # shellcheck disable=SC1091
    source /opt/elasticbeanstalk/deployment/env
    set +a
fi

run_as_webapp() {
    sudo -u webapp env \
        MOODLE_DB_HOST="${MOODLE_DB_HOST:-}" \
        MOODLE_DB_NAME="${MOODLE_DB_NAME:-}" \
        MOODLE_DB_USER="${MOODLE_DB_USER:-}" \
        MOODLE_DB_PASS="${MOODLE_DB_PASS:-}" \
        MOODLE_DB_SSL_MODE="${MOODLE_DB_SSL_MODE:-verify-full}" \
        MOODLE_WWWROOT="${MOODLE_WWWROOT:-}" \
        MOODLE_REDIS_HOST="${MOODLE_REDIS_HOST:-}" \
        MOODLE_REDIS_AUTH="${MOODLE_REDIS_AUTH:-}" \
        "$@"
}

warm_caches() {
    echo "Pre-warming Moodle theme CSS, MUC caches, and OPcache..."
    if [[ -f "${APP_DIR}/admin/cli/build_theme_css.php" ]]; then
        ACTIVE_THEME="$(run_as_webapp php "${APP_DIR}/admin/cli/cfg.php" --name=theme 2>/dev/null | tr -d '[:space:]' || true)"
        if [[ -n "$ACTIVE_THEME" ]]; then
            run_as_webapp php "${APP_DIR}/admin/cli/build_theme_css.php" --themes="$ACTIVE_THEME" || true
        else
            run_as_webapp php "${APP_DIR}/admin/cli/build_theme_css.php" || true
        fi
    fi

    WWW_BASE="${MOODLE_WWWROOT%/}"
    WWW_HOST="$(printf '%s' "$WWW_BASE" | sed -E 's|^https?://||; s|/.*$||')"
    CURL_HOST_ARGS=()
    if [[ -n "$WWW_HOST" ]]; then
        CURL_HOST_ARGS=(-H "Host: ${WWW_HOST}" -H "X-Forwarded-Proto: https")
    fi

    LOGIN_HTML="$(curl -k -s -L --max-time 60 "${CURL_HOST_ARGS[@]}" "https://127.0.0.1/login/index.php" || true)"
    if [[ -n "$LOGIN_HTML" && -n "$WWW_BASE" ]]; then
        ESCAPED_WWW_BASE="$(printf '%s' "$WWW_BASE" | sed -e 's/[.[\*^()+?{|]/\\&/g' -e 's/\$/\\$/g')"
        ASSET_PATHS="$(
            printf '%s' "$LOGIN_HTML" \
                | grep -oE "${ESCAPED_WWW_BASE}/(theme/styles\.php|lib/requirejs\.php|lib/javascript\.php)[^\"'<> ]+" \
                | sed -e 's/&amp;/\&/g' -e "s|^${ESCAPED_WWW_BASE}||" \
                | sort -u || true
        )"
        for ASSET_PATH in $ASSET_PATHS; do
            curl -k -s -o /dev/null --max-time 60 "${CURL_HOST_ARGS[@]}" "https://127.0.0.1${ASSET_PATH}" || true
        done
    fi
}

cleanup() {
    if [[ "$MAINTENANCE_ACTIVE" -eq 1 ]]; then
        echo "Disabling Moodle maintenance mode..."
        run_as_webapp php "${APP_DIR}/admin/cli/maintenance.php" --disable || true
        MAINTENANCE_ACTIVE=0
    fi
}
trap cleanup EXIT

mountpoint -q /mnt/moodledata || { echo "ERROR: /mnt/moodledata is not mounted." >&2; exit 1; }
cd "$APP_DIR"

# Serialize concurrent upgrades across scaling nodes via EFS NFSv4.1 advisory lock.
# Waiting nodes re-check --is-pending after acquiring the lock to avoid racing schemas.
exec 9>"$LOCK_FILE"
echo "Acquiring EFS upgrade lock ($LOCK_FILE)..."
flock -w 600 9 || { echo "ERROR: Timed out waiting for upgrade lock." >&2; exit 1; }

set +e
PENDING_OUTPUT="$(run_as_webapp php admin/cli/upgrade.php --is-pending 2>&1)"
PENDING_RC=$?
set -e

if [[ "$PENDING_RC" -eq 2 || "$PENDING_OUTPUT" == *"An upgrade is pending"* ]]; then
    echo "Pending Moodle upgrade detected. Enabling maintenance mode..."
    run_as_webapp php admin/cli/maintenance.php --enable
    MAINTENANCE_ACTIVE=1

    echo "Running Moodle CLI database & plugin upgrade..."
    run_as_webapp php admin/cli/upgrade.php --non-interactive

    echo "Purging Moodle caches..."
    run_as_webapp php admin/cli/purge_caches.php

    echo "Disabling Moodle maintenance mode..."
    run_as_webapp php admin/cli/maintenance.php --disable
    MAINTENANCE_ACTIVE=0

    warm_caches
    echo "Moodle CLI upgrade completed successfully."
elif [[ "$PENDING_RC" -eq 0 || "$PENDING_OUTPUT" == *"No upgrade needed"* ]]; then
    echo "No pending Moodle upgrade detected."
    if [[ -z "$(ls -A "$LOCAL_CACHE_DIR" 2>/dev/null || true)" ]]; then
        warm_caches
    fi
else
    echo "ERROR: Upgrade status check failed (exit $PENDING_RC):" >&2
    echo "$PENDING_OUTPUT" >&2
    exit 1
fi
EOF

cat <<'EOF' > "$OUT_DIR/.platform/hooks/postdeploy/99_verify_health.sh"
#!/usr/bin/env bash
set -euo pipefail

LOG_TAG="MoodleHealthCheck"
log_info()  { echo "[INFO]  [$LOG_TAG] $1"; }
log_error() { echo "[ERROR] [$LOG_TAG] $1" >&2; }

DB_HOST="${DB_HOST:-}"
REDIS_HOST="${REDIS_HOST:-}"
if [[ -x /opt/elasticbeanstalk/bin/get-config ]]; then
    EB_DB_HOST="$(/opt/elasticbeanstalk/bin/get-config environment -k MOODLE_DB_HOST 2>/dev/null || true)"
    EB_REDIS_HOST="$(/opt/elasticbeanstalk/bin/get-config environment -k MOODLE_REDIS_HOST 2>/dev/null || true)"
    DB_HOST="${DB_HOST:-$EB_DB_HOST}"
    REDIS_HOST="${REDIS_HOST:-$EB_REDIS_HOST}"
fi

# 1. Verify CA bundles exist
[[ -s /etc/pki/rds/global-bundle.pem ]] || { log_error "Missing /etc/pki/rds/global-bundle.pem"; exit 1; }
[[ -s /etc/pki/tls/certs/ca-bundle.crt ]] || { log_error "Missing /etc/pki/tls/certs/ca-bundle.crt"; exit 1; }

# 2. Redis TLS handshake with CA verification
if [[ -n "$REDIS_HOST" ]]; then
    if echo | timeout 5 openssl s_client -connect "${REDIS_HOST}:6379" -servername "$REDIS_HOST" -CAfile /etc/pki/tls/certs/ca-bundle.crt -verify_return_error -brief >/dev/null 2>&1; then
        log_info "Redis verified TLS (6379): SUCCESS"
    else
        log_error "Redis verified TLS (6379): FAILED ($REDIS_HOST)"
        exit 1
    fi
fi

# 3. Aurora MySQL STARTTLS handshake with RDS CA verification
if [[ -n "$DB_HOST" ]]; then
    if echo | timeout 5 openssl s_client -starttls mysql -connect "${DB_HOST}:3306" -CAfile /etc/pki/rds/global-bundle.pem -verify_return_error -brief >/dev/null 2>&1; then
        log_info "Aurora verified TLS (3306): SUCCESS"
    else
        log_error "Aurora verified TLS (3306): FAILED ($DB_HOST)"
        exit 1
    fi
else
    log_error "DB_HOST could not be resolved."
    exit 1
fi

# 4. EFS mount
mountpoint -q /mnt/moodledata || { log_error "EFS /mnt/moodledata is NOT mounted"; exit 1; }
log_info "EFS mount: OK"

# 5. Services & Nginx PID
for SERVICE in nginx php-fpm; do
    systemctl is-active --quiet "$SERVICE" || { log_error "Service '$SERVICE' is not running"; exit 1; }
done
NGINX_PID="$(tr -d '[:space:]' < /run/nginx.pid 2>/dev/null || true)"
[[ "$NGINX_PID" =~ ^[0-9]+$ ]] && kill -0 "$NGINX_PID" 2>/dev/null || { log_error "Stale Nginx PID file"; exit 1; }
nginx -t >/dev/null

# 6. Local HTTPS listener & confirm /sys-test.php is blocked
HTTP_CODE="$(curl -k -s -o /dev/null -w "%{http_code}" https://127.0.0.1/)" || HTTP_CODE="000"
if [[ "$HTTP_CODE" -ge 200 && "$HTTP_CODE" -lt 500 ]]; then
    log_info "Local HTTPS endpoint: HTTP $HTTP_CODE"
else
    log_error "Local HTTPS health check failed (HTTP $HTTP_CODE)"
    exit 1
fi

SYSTEST_CODE="$(curl -k -s -o /dev/null -w "%{http_code}" https://127.0.0.1/sys-test.php)" || SYSTEST_CODE="000"
if [[ "$SYSTEST_CODE" != "404" ]]; then
    log_error "Expected /sys-test.php to return 404, got HTTP $SYSTEST_CODE"
    exit 1
fi
log_info "Verified /sys-test.php returns 404. Health check passed."
EOF

# Mirror hooks for platform-config updates
ln -sf ../../hooks/predeploy/01_ssl_cert.sh "$OUT_DIR/.platform/confighooks/predeploy/01_ssl_cert.sh"
ln -sf ../../hooks/postdeploy/00_real_ip.sh "$OUT_DIR/.platform/confighooks/postdeploy/00_real_ip.sh"
ln -sf ../../hooks/postdeploy/01_reload_nginx.sh "$OUT_DIR/.platform/confighooks/postdeploy/01_reload_nginx.sh"
ln -sf ../../hooks/postdeploy/99_verify_health.sh "$OUT_DIR/.platform/confighooks/postdeploy/99_verify_health.sh"

find "$OUT_DIR/.platform" -type f -name "*.sh" -exec chmod 755 {} +

# ------------------------------------------------------------------------------
# config.php (verified TLS for Aurora MySQL & ElastiCache Redis; zero secrets)
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/config.php"
<?php
unset($CFG);
global $CFG;
$CFG = new stdClass();

$CFG->dbtype    = 'auroramysql';
$CFG->dblibrary = 'native';
$CFG->dbhost    = getenv('MOODLE_DB_HOST');
$CFG->dbname    = getenv('MOODLE_DB_NAME') ?: 'moodle';
$CFG->dbuser    = getenv('MOODLE_DB_USER');
$CFG->dbpass    = getenv('MOODLE_DB_PASS');
$CFG->prefix    = 'mdl_';
$CFG->dboptions = array(
    'dbpersist'   => 0,
    'dbport'      => 3306,
    'dbsocket'    => '',
    'dbcollation' => 'utf8mb4_unicode_ci',
    'ssl'         => getenv('MOODLE_DB_SSL_MODE') ?: 'verify-full',
    'sslca'       => '/etc/pki/rds/global-bundle.pem',
);

$CFG->wwwroot              = getenv('MOODLE_WWWROOT');
$CFG->dataroot             = '/mnt/moodledata';
$CFG->admin                = 'admin';
$CFG->directorypermissions = 02775;
$CFG->filepermissions      = 00644;

// Auto-scaling local cache & reverse-proxy HTTPS settings
$CFG->localcachedir    = '/tmp/moodle-localcache';
$CFG->sslproxy         = true;
$CFG->routerconfigured = true;
$CFG->preventexecpath  = true;

// ElastiCache Redis session handling with verified TLS via AL2023 CA bundle
$CFG->session_handler_class = '\core\session\redis';
$CFG->session_redis_host    = getenv('MOODLE_REDIS_HOST');
$CFG->session_redis_port    = 6379;
$CFG->session_redis_encrypt = [
    'cafile' => '/etc/pki/tls/certs/ca-bundle.crt',
];
$CFG->session_redis_auth                 = getenv('MOODLE_REDIS_AUTH') ?: '';
$CFG->session_redis_prefix               = 'mdl_sess_';
$CFG->session_redis_acquire_lock_timeout = 120;
$CFG->session_redis_lock_expire          = 7200;

require_once(__DIR__ . '/lib/setup.php');
EOF

# ------------------------------------------------------------------------------
# .github/workflows/deploy.yml (OIDC, patched setup-php, native shellcheck)
# ------------------------------------------------------------------------------
cat <<'EOF' > "$OUT_DIR/.github/workflows/deploy.yml"
name: Deploy Moodle to AWS

on:
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: eb-deploy-${{ vars.EB_ENV_NAME }}
  cancel-in-progress: false

jobs:
  validate:
    name: Validate PHP, Hooks & Configs
    runs-on: ubuntu-latest
    env:
      TARGET_BRANCH: ${{ vars.TARGET_BRANCH }}
    steps:
      - name: Enforce Target Branch
        run: |
          if [[ "${{ github.ref }}" != "refs/heads/${TARGET_BRANCH}" ]]; then
            echo "Error: Deployments are restricted to ${TARGET_BRANCH} (triggered from ${{ github.ref }})." >&2
            exit 1
          fi

      - name: Checkout Code
        uses: actions/checkout@v6.1.0
        with:
          ref: ${{ vars.TARGET_BRANCH }}
          persist-credentials: false

      - name: Block Web-Exposed Diagnostics
        run: |
          if [[ -f "sys-test.php" || -f "public/sys-test.php" ]]; then
            echo "Error: Remove sys-test.php before deploying. Use 03-verify-stack.sh --run-ssm instead." >&2
            exit 1
          fi

      - name: Setup PHP 8.3 (CVE-2026-46420 patched)
        uses: shivammathur/setup-php@2.37.1
        with:
          php-version: '8.3'

      - name: Lint config.php
        run: |
          if [[ -f "config.php" ]]; then
            php -l config.php
          else
            echo "Notice: config.php not found in repo root; skipping."
          fi

      - name: Run ShellCheck (preinstalled binary)
        run: |
          mapfile -t SH_FILES < <(find .platform/hooks -type f -name "*.sh" | sort)
          if [[ "${#SH_FILES[@]}" -gt 0 ]]; then
            shellcheck "${SH_FILES[@]}"
          fi

      - name: Lint YAML (.ebextensions & workflow)
        run: |
          sudo apt-get update -qq && sudo apt-get install -y -qq yamllint
          yamllint -d "{extends: relaxed, rules: {line-length: disable}}" .ebextensions/ .github/workflows/

  deploy:
    name: Deploy to Elastic Beanstalk (OIDC)
    needs: validate
    runs-on: ubuntu-latest
    environment: ${{ vars.GITHUB_ENVIRONMENT }}
    permissions:
      contents: read
      id-token: write
    steps:
      - name: Checkout Code
        uses: actions/checkout@v6.1.0
        with:
          ref: ${{ vars.TARGET_BRANCH }}
          persist-credentials: false

      - name: Zip Moodle Code
        run: |
          zip -r -q moodle-deployment.zip . \
            -x "*.git*" ".github/*" "*.env" "*.pem" "*.key" "ses-smtp*" "sys-test.php" "public/sys-test.php" ".rebuild-state/*"

      - name: Configure AWS Credentials via OIDC
        uses: aws-actions/configure-aws-credentials@v6.3.3
        with:
          role-to-assume: ${{ vars.AWS_DEPLOY_ROLE_ARN }}
          aws-region: ${{ vars.AWS_REGION }}
          role-duration-seconds: 3600

      - name: Deploy to Elastic Beanstalk
        uses: aws-actions/aws-elasticbeanstalk-deploy@v1.1.2
        with:
          aws-region: ${{ vars.AWS_REGION }}
          application-name: ${{ vars.EB_APP_NAME }}
          environment-name: ${{ vars.EB_ENV_NAME }}
          version-label: ${{ github.sha }}-${{ github.run_number }}-${{ github.run_attempt }}
          deployment-package-path: moodle-deployment.zip
          use-existing-application-version-if-available: false
EOF

echo "Bundle generated successfully in: $OUT_DIR"
echo "Suggested repo variables (Settings -> Secrets and variables -> Actions -> Variables):"
echo "  AWS_REGION, AWS_DEPLOY_ROLE_ARN, EB_APP_NAME, EB_ENV_NAME, TARGET_BRANCH=$TARGET_BRANCH, GITHUB_ENVIRONMENT"
echo "Copy contents of $OUT_DIR into your Moodle repository root, then verify locally with:"
echo "  shellcheck $OUT_DIR/.platform/hooks/*/*.sh"
echo "  php -l $OUT_DIR/config.php"
