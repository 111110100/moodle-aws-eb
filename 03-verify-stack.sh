#!/usr/bin/env bash
# ==============================================================================
# 03-verify-stack.sh
# Read-only AWS security/stability audit, external perimeter probe, and optional
# in-instance SSM checks replacing web-exposed sys-test.php.
#
# Never modifies AWS infrastructure or prints secrets.
# Exits non-zero if any FAIL check occurs (or WARN with --strict).
# ==============================================================================
set -euo pipefail

SCRIPT_NAME="$(basename "$0")"
STATE_FILE=""
REGION="${AWS_REGION:-ap-southeast-2}"
ENV_NAME="${ENV_NAME:-}"
DOMAIN_NAME="${DOMAIN_NAME:-}"
DB_CLUSTER_ID="${DB_CLUSTER_ID:-}"
REDIS_ID="${REDIS_ID:-}"
EFS_ID="${EFS_ID:-}"
S3_BUCKET_NAME="${S3_BUCKET_NAME:-}"
ALB_ARN="${ALB_ARN:-}"
ALB_DNS_NAME="${ALB_DNS_NAME:-}"
LISTENER_443_ARN="${LISTENER_443_ARN:-}"
EB_EC2_SG_ID="${EB_EC2_SG_ID:-}"
EB_ALB_SG_ID="${EB_ALB_SG_ID:-}"
RDS_SG_ID="${RDS_SG_ID:-}"
REDIS_SG_ID="${REDIS_SG_ID:-}"
EFS_SG_ID="${EFS_SG_ID:-}"
ORIGIN_HEADER_NAME="${ORIGIN_HEADER_NAME:-X-Origin-Verify}"
ORIGIN_HEADER_SECRET="${ORIGIN_HEADER_SECRET:-}"
RUN_SSM=0
STRICT=0

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME [options]

Options:
  --state FILE                 Load resource IDs from .rebuild-state/<slug>.env
  --region REGION              AWS region (default: ap-southeast-2)
  --env NAME                   EB environment name
  --domain FQDN                Public domain name
  --db-cluster ID              Aurora cluster identifier
  --redis-id ID                ElastiCache replication group ID
  --efs-id ID                  EFS filesystem ID
  --bucket NAME                Dedicated S3 bucket name
  --alb-dns DNS                ALB DNS name for direct bypass probe
  --origin-header-name NAME    Secret header name (default: X-Origin-Verify)
  --origin-header-secret VAL   Optional valid secret value to verify allow path
  --run-ssm                    Run read-only TLS/EFS/Nginx/flock checks on 1 EC2 node via SSM
  --strict                     Exit non-zero on WARN as well as FAIL
  -h, --help                   Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --state) STATE_FILE="$2"; shift 2 ;;
        --region) REGION="$2"; shift 2 ;;
        --env) ENV_NAME="$2"; shift 2 ;;
        --domain) DOMAIN_NAME="$2"; shift 2 ;;
        --db-cluster) DB_CLUSTER_ID="$2"; shift 2 ;;
        --redis-id) REDIS_ID="$2"; shift 2 ;;
        --efs-id) EFS_ID="$2"; shift 2 ;;
        --bucket) S3_BUCKET_NAME="$2"; shift 2 ;;
        --alb-dns) ALB_DNS_NAME="$2"; shift 2 ;;
        --origin-header-name) ORIGIN_HEADER_NAME="$2"; shift 2 ;;
        --origin-header-secret) ORIGIN_HEADER_SECRET="$2"; shift 2 ;;
        --run-ssm) RUN_SSM=1; shift ;;
        --strict) STRICT=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [[ -n "$STATE_FILE" ]]; then
    [[ -f "$STATE_FILE" ]] || { echo "ERROR: State file not found: $STATE_FILE" >&2; exit 1; }
    case "$STATE_FILE" in
        *.json)
            while IFS= read -r line; do
                key="${line%%=*}"
                val="${line#*=}"
                case "$key" in
                    AWS_REGION)          AWS_REGION="${AWS_REGION:-$val}" ;;
                    ENV_NAME)            ENV_NAME="${ENV_NAME:-$val}" ;;
                    DOMAIN_NAME)         DOMAIN_NAME="${DOMAIN_NAME:-$val}" ;;
                    DB_CLUSTER_ID)       DB_CLUSTER_ID="${DB_CLUSTER_ID:-$val}" ;;
                    REDIS_ID)            REDIS_ID="${REDIS_ID:-$val}" ;;
                    EFS_ID)              EFS_ID="${EFS_ID:-$val}" ;;
                    S3_BUCKET_NAME)      S3_BUCKET_NAME="${S3_BUCKET_NAME:-$val}" ;;
                    ALB_ARN)             ALB_ARN="${ALB_ARN:-$val}" ;;
                    ALB_DNS_NAME)        ALB_DNS_NAME="${ALB_DNS_NAME:-$val}" ;;
                    LISTENER_443_ARN)    LISTENER_443_ARN="${LISTENER_443_ARN:-$val}" ;;
                    EB_EC2_SG_ID)        EB_EC2_SG_ID="${EB_EC2_SG_ID:-$val}" ;;
                    EB_ALB_SG_ID)        EB_ALB_SG_ID="${EB_ALB_SG_ID:-$val}" ;;
                    RDS_SG_ID)           RDS_SG_ID="${RDS_SG_ID:-$val}" ;;
                    REDIS_SG_ID)         REDIS_SG_ID="${REDIS_SG_ID:-$val}" ;;
                    EFS_SG_ID)           EFS_SG_ID="${EFS_SG_ID:-$val}" ;;
                    ORIGIN_HEADER_NAME)  ORIGIN_HEADER_NAME="${ORIGIN_HEADER_NAME:-$val}" ;;
                esac
            done < <(python3 - "$STATE_FILE" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
state = data.get("state", data) if isinstance(data, dict) else {}
if not isinstance(state, dict):
    sys.exit("ERROR: Invalid JSON state structure")
for k, v in state.items():
    if isinstance(k, str) and k.isidentifier() and k.isupper() and v is not None:
        s = str(v).replace("\r", "").replace("\n", "")
        print(f"{k}={s}")
PY
)
            ;;
        *)
            # shellcheck disable=SC1090
            source "$STATE_FILE"
            ;;
    esac
    REGION="${AWS_REGION:-$REGION}"
fi

export AWS_PAGER=""
for cmd in aws jq curl python3; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: Missing required tool: $cmd" >&2; exit 1; }
done

pass() { printf '[PASS] %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }
warn() { printf '[WARN] %s\n' "$*"; WARN_COUNT=$((WARN_COUNT + 1)); }
fail() { printf '[FAIL] %s\n' "$*"; FAIL_COUNT=$((FAIL_COUNT + 1)); }

sg_allows_only_source() {
    local target_sg="$1"
    local port="$2"
    local expected_src_sg="$3"
    local label="$4"

    [[ -n "$target_sg" && "$target_sg" != "None" ]] || { warn "$label: SG not provided"; return 0; }
    local sg_json
    sg_json="$(aws ec2 describe-security-groups --region "$REGION" --group-ids "$target_sg" --output json)"
    local verdict
    verdict="$(printf '%s' "$sg_json" | TARGET_PORT="$port" EXPECTED_SG="$expected_src_sg" python3 - <<'PY'
import json, os, sys
port = int(os.environ["TARGET_PORT"])
expected = os.environ["EXPECTED_SG"]
data = json.load(sys.stdin)
perms = data["SecurityGroups"][0].get("IpPermissions", [])
matched_expected = False
bad = []
for p in perms:
    fp, tp = p.get("FromPort"), p.get("ToPort")
    if p.get("IpProtocol") == "-1" or (fp is not None and tp is not None and fp <= port <= tp):
        for r in p.get("IpRanges", []):
            bad.append(f"CIDR {r.get('CidrIp')}")
        for r in p.get("Ipv6Ranges", []):
            bad.append(f"CIDR6 {r.get('CidrIpv6')}")
        for r in p.get("PrefixListIds", []):
            bad.append(f"PL {r.get('PrefixListId')}")
        for g in p.get("UserIdGroupPairs", []):
            gid = g.get("GroupId")
            if expected and gid == expected:
                matched_expected = True
            else:
                bad.append(f"SG {gid}")
if bad:
    print("BAD:" + ",".join(bad))
elif expected and not matched_expected:
    print("MISSING")
else:
    print("OK")
PY
)"
    case "$verdict" in
        OK) pass "$label ($target_sg:$port restricted strictly to $expected_src_sg)" ;;
        MISSING) fail "$label ($target_sg:$port missing rule from $expected_src_sg)" ;;
        BAD:*) fail "$label ($target_sg:$port has broad/unexpected ingress: ${verdict#BAD:})" ;;
    esac
}

echo "=== 1. AWS Infrastructure & Security Posture ==="

# Elastic Beanstalk
if [[ -n "$ENV_NAME" ]]; then
    EB_JSON="$(aws elasticbeanstalk describe-environments --region "$REGION" --environment-names "$ENV_NAME" --output json)"
    EB_COUNT="$(echo "$EB_JSON" | jq '.Environments | length')"
    if [[ "$EB_COUNT" -eq 0 ]]; then
        fail "EB environment '$ENV_NAME' not found in $REGION"
    else
        EB_STATUS="$(echo "$EB_JSON" | jq -r '.Environments[0].Status')"
        EB_HEALTH="$(echo "$EB_JSON" | jq -r '.Environments[0].Health')"
        APP_NAME="$(echo "$EB_JSON" | jq -r '.Environments[0].ApplicationName')"
        [[ "$EB_STATUS" == "Ready" ]] && pass "EB status is Ready" || warn "EB status is $EB_STATUS"
        [[ "$EB_HEALTH" == "Green" ]] && pass "EB health is Green" || warn "EB health is $EB_HEALTH"

        CFG_JSON="$(aws elasticbeanstalk describe-configuration-settings --region "$REGION" --application-name "$APP_NAME" --environment-name "$ENV_NAME" --output json)"
        IMDSV1="$(echo "$CFG_JSON" | jq -r '.ConfigurationSettings[0].OptionSettings[] | select(.Namespace=="aws:autoscaling:launchconfiguration" and .OptionName=="DisableIMDSv1") | .Value' | head -n1)"
        [[ "$IMDSV1" == "true" ]] && pass "EB DisableIMDSv1=true" || fail "EB DisableIMDSv1 is '$IMDSV1' (should be true)"

        CFG_WWW="$(echo "$CFG_JSON" | jq -r '.ConfigurationSettings[0].OptionSettings[] | select(.Namespace=="aws:elasticbeanstalk:application:environment" and .OptionName=="MOODLE_WWWROOT") | .Value' | head -n1)"
        [[ "$CFG_WWW" == https://* ]] && pass "MOODLE_WWWROOT uses HTTPS ($CFG_WWW)" || fail "MOODLE_WWWROOT is not HTTPS: '$CFG_WWW'"

        MANAGED="$(echo "$CFG_JSON" | jq -r '.ConfigurationSettings[0].OptionSettings[] | select(.Namespace=="aws:elasticbeanstalk:managedactions" and .OptionName=="ManagedActionsEnabled") | .Value' | head -n1)"
        [[ "$MANAGED" == "true" ]] && pass "EB managed platform updates enabled" || warn "EB managed platform updates not enabled"
    fi
fi

# Aurora MySQL
if [[ -n "$DB_CLUSTER_ID" ]]; then
    DB_JSON="$(aws rds describe-db-clusters --region "$REGION" --db-cluster-identifier "$DB_CLUSTER_ID" --output json 2>/dev/null || echo '{}')"
    if [[ "$(echo "$DB_JSON" | jq '(.DBClusters // []) | length')" -eq 0 ]]; then
        fail "Aurora cluster '$DB_CLUSTER_ID' not found"
    else
        DB_STATUS="$(echo "$DB_JSON" | jq -r '.DBClusters[0].Status')"
        DB_ENC="$(echo "$DB_JSON" | jq -r '.DBClusters[0].StorageEncrypted')"
        DB_RET="$(echo "$DB_JSON" | jq -r '.DBClusters[0].BackupRetentionPeriod')"
        DB_PG="$(echo "$DB_JSON" | jq -r '.DBClusters[0].DBClusterParameterGroup')"
        DB_DEL="$(echo "$DB_JSON" | jq -r '.DBClusters[0].DeletionProtection')"

        [[ "$DB_STATUS" == "available" ]] && pass "Aurora status: available" || fail "Aurora status: $DB_STATUS"
        [[ "$DB_ENC" == "true" ]] && pass "Aurora StorageEncrypted=true" || fail "Aurora StorageEncrypted=$DB_ENC"
        [[ "$DB_RET" -ge 7 ]] && pass "Aurora BackupRetentionPeriod=${DB_RET}d (PITR enabled)" || warn "Aurora BackupRetentionPeriod=${DB_RET}d (<7 days)"
        [[ "$DB_DEL" == "true" ]] && pass "Aurora DeletionProtection=true" || warn "Aurora DeletionProtection=$DB_DEL"

        RST="$(aws rds describe-db-cluster-parameters --region "$REGION" --db-cluster-parameter-group-name "$DB_PG" --query "Parameters[?ParameterName=='require_secure_transport'].ParameterValue | [0]" --output text)"
        [[ "$RST" == "ON" || "$RST" == "1" ]] && pass "Aurora require_secure_transport=$RST" || fail "Aurora require_secure_transport=$RST (expected ON)"

        sg_allows_only_source "$RDS_SG_ID" 3306 "$EB_EC2_SG_ID" "Aurora SG chaining"
    fi
fi

# ElastiCache Redis
if [[ -n "$REDIS_ID" ]]; then
    REDIS_JSON="$(aws elasticache describe-replication-groups --region "$REGION" --replication-group-id "$REDIS_ID" --output json 2>/dev/null || echo '{}')"
    if [[ "$(echo "$REDIS_JSON" | jq '(.ReplicationGroups // []) | length')" -eq 0 ]]; then
        fail "Redis replication group '$REDIS_ID' not found"
    else
        R_STATUS="$(echo "$REDIS_JSON" | jq -r '.ReplicationGroups[0].Status')"
        R_TLS="$(echo "$REDIS_JSON" | jq -r '.ReplicationGroups[0].TransitEncryptionEnabled')"
        R_REST="$(echo "$REDIS_JSON" | jq -r '.ReplicationGroups[0].AtRestEncryptionEnabled')"
        R_AUTH="$(echo "$REDIS_JSON" | jq -r '.ReplicationGroups[0].AuthTokenEnabled')"
        R_FO="$(echo "$REDIS_JSON" | jq -r '.ReplicationGroups[0].AutomaticFailover')"

        [[ "$R_STATUS" == "available" ]] && pass "Redis status: available" || fail "Redis status: $R_STATUS"
        [[ "$R_TLS" == "true" ]] && pass "Redis TransitEncryptionEnabled=true" || fail "Redis TransitEncryptionEnabled=$R_TLS"
        [[ "$R_REST" == "true" ]] && pass "Redis AtRestEncryptionEnabled=true" || fail "Redis AtRestEncryptionEnabled=$R_REST"
        [[ "$R_AUTH" == "true" ]] && pass "Redis AuthTokenEnabled=true" || fail "Redis AuthTokenEnabled=$R_AUTH"
        [[ "$R_FO" == "enabled" ]] && pass "Redis AutomaticFailover=enabled" || warn "Redis AutomaticFailover=$R_FO"

        sg_allows_only_source "$REDIS_SG_ID" 6379 "$EB_EC2_SG_ID" "Redis SG chaining"
    fi
fi

# EFS
if [[ -n "$EFS_ID" ]]; then
    EFS_ENC="$(aws efs describe-file-systems --region "$REGION" --file-system-id "$EFS_ID" --query 'FileSystems[0].Encrypted' --output text 2>/dev/null || echo "missing")"
    [[ "$EFS_ENC" == "true" ]] && pass "EFS Encrypted=true ($EFS_ID)" || fail "EFS Encrypted=$EFS_ENC ($EFS_ID)"
    sg_allows_only_source "$EFS_SG_ID" 2049 "$EB_EC2_SG_ID" "EFS SG chaining"
fi

# S3
if [[ -n "$S3_BUCKET_NAME" ]]; then
    PAB="$(aws s3api get-public-access-block --region "$REGION" --bucket "$S3_BUCKET_NAME" --output json 2>/dev/null || echo '{}')"
    PAB_OK="$(echo "$PAB" | jq '[.PublicAccessBlockConfiguration.BlockPublicAcls, .PublicAccessBlockConfiguration.IgnorePublicAcls, .PublicAccessBlockConfiguration.BlockPublicPolicy, .PublicAccessBlockConfiguration.RestrictPublicBuckets] | all')"
    [[ "$PAB_OK" == "true" ]] && pass "S3 PublicAccessBlock fully enabled ($S3_BUCKET_NAME)" || fail "S3 PublicAccessBlock incomplete ($S3_BUCKET_NAME)"

    SSE="$(aws s3api get-bucket-encryption --region "$REGION" --bucket "$S3_BUCKET_NAME" --query 'ServerSideEncryptionConfiguration.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm' --output text 2>/dev/null || echo "NONE")"
    [[ "$SSE" == "aws:kms" || "$SSE" == "AES256" ]] && pass "S3 default encryption: $SSE" || fail "S3 encryption missing ($SSE)"

    POL_TLS="$(aws s3api get-bucket-policy --region "$REGION" --bucket "$S3_BUCKET_NAME" --query 'Policy' --output text 2>/dev/null | grep -c 'aws:SecureTransport' || true)"
    [[ "$POL_TLS" -ge 1 ]] && pass "S3 bucket policy enforces TLS (aws:SecureTransport)" || warn "S3 bucket policy missing aws:SecureTransport deny"
fi

# ALB Listeners & SG
if [[ -n "$ALB_ARN" && "$ALB_ARN" != "None" ]]; then
    L_JSON="$(aws elbv2 describe-listeners --region "$REGION" --load-balancer-arn "$ALB_ARN" --output json)"
    HAS_80="$(echo "$L_JSON" | jq '[.Listeners[] | select(.Port==80)] | length')"
    [[ "$HAS_80" -eq 0 ]] && pass "ALB port 80 listener disabled" || warn "ALB port 80 listener is enabled"

    L443="$(echo "$L_JSON" | jq '.Listeners[] | select(.Port==443)')"
    if [[ -z "$L443" ]]; then
        fail "ALB missing port 443 HTTPS listener"
    else
        MTLS_MODE="$(echo "$L443" | jq -r '.MutualAuthentication.Mode // "off"')"
        DEF_ACTION="$(echo "$L443" | jq -r '.DefaultActions[0].Type // "unknown"')"
        DEF_CODE="$(echo "$L443" | jq -r '.DefaultActions[0].FixedResponseConfig.StatusCode // ""')"
        [[ "$MTLS_MODE" == "verify" ]] && pass "ALB mTLS enabled (Mode=verify)" || warn "ALB mTLS Mode=$MTLS_MODE (recommend custom CA mTLS)"
        [[ "$DEF_ACTION" == "fixed-response" && "$DEF_CODE" == "403" ]] && pass "ALB default rule returns fixed 403" || warn "ALB default rule is $DEF_ACTION (recommend fixed 403)"
    fi

    if [[ -n "$EB_ALB_SG_ID" && "$EB_ALB_SG_ID" != "None" ]]; then
        OPEN_443="$(aws ec2 describe-security-groups --region "$REGION" --group-ids "$EB_ALB_SG_ID" \
            --query "SecurityGroups[0].IpPermissions[?FromPort==\`443\` || IpProtocol=='-1'].IpRanges[?CidrIp=='0.0.0.0/0']" --output text)"
        [[ -z "$OPEN_443" ]] && pass "ALB SG does NOT allow 0.0.0.0/0 on 443" || fail "ALB SG allows 0.0.0.0/0 on port 443!"
    fi
fi

echo ""
echo "=== 2. External Perimeter & Origin-Bypass Probes ==="

if [[ -n "$DOMAIN_NAME" ]]; then
    SYSTEST_CODE="$(curl -s -o /dev/null -w "%{http_code}" --max-time 15 "https://${DOMAIN_NAME}/sys-test.php")" || SYSTEST_CODE="000"
    [[ "$SYSTEST_CODE" == "404" ]] && pass "Public /sys-test.php returns 404" || fail "Public /sys-test.php returned HTTP $SYSTEST_CODE (expected 404)"

    HEADERS="$(curl -sI --max-time 15 "https://${DOMAIN_NAME}/login/index.php" || true)"
    echo "$HEADERS" | grep -qi "^strict-transport-security:" && pass "HSTS header present" || warn "HSTS header missing on /login/index.php"
    echo "$HEADERS" | grep -qi "^x-content-type-options:.*nosniff" && pass "X-Content-Type-Options: nosniff present" || warn "X-Content-Type-Options missing"
    echo "$HEADERS" | grep -qi "^location: *http://" && fail "Insecure http:// redirect detected in Location header" || pass "No http:// redirect in Location header"
fi

if [[ -n "$ALB_DNS_NAME" && "$ALB_DNS_NAME" != "None" ]]; then
    # Direct ALB request (no client cert, no secret header, forged CF-Connecting-IP)
    set +e
    BYPASS_CODE="$(curl -k -s -o /dev/null -w "%{http_code}" --max-time 10 -H "Host: ${DOMAIN_NAME:-invalid.local}" -H "CF-Connecting-IP: 1.2.3.4" "https://${ALB_DNS_NAME}/")"
    BYPASS_RC=$?
    set -e
    if [[ "$BYPASS_RC" -ne 0 || "$BYPASS_CODE" == "403" || "$BYPASS_CODE" == "000" ]]; then
        pass "Direct ALB bypass blocked (curl rc=$BYPASS_RC, HTTP $BYPASS_CODE)"
    else
        fail "Direct ALB bypass succeeded with HTTP $BYPASS_CODE!"
    fi

    if [[ -n "$ORIGIN_HEADER_SECRET" ]]; then
        VALID_CODE="$(curl -k -s -o /dev/null -w "%{http_code}" --max-time 10 -H "Host: ${DOMAIN_NAME}" -H "${ORIGIN_HEADER_NAME}: ${ORIGIN_HEADER_SECRET}" "https://${ALB_DNS_NAME}/login/index.php")" || VALID_CODE="000"
        [[ "$VALID_CODE" == "200" || "$VALID_CODE" == "303" ]] && pass "ALB accepts valid $ORIGIN_HEADER_NAME (HTTP $VALID_CODE)" || warn "ALB valid secret header test returned HTTP $VALID_CODE"
    fi
fi

# ------------------------------------------------------------------------------
# 3. In-instance SSM verification (replaces web-exposed sys-test.php!)
# ------------------------------------------------------------------------------
if [[ "$RUN_SSM" -eq 1 ]]; then
    echo ""
    echo "=== 3. In-Instance SSM Checks (replacing sys-test.php) ==="
    [[ -n "$ENV_NAME" ]] || { fail "--run-ssm requires --env or --state"; }

    INSTANCE_ID="$(aws elasticbeanstalk describe-environment-resources \
        --region "$REGION" \
        --environment-name "$ENV_NAME" \
        --query "EnvironmentResources.Instances[0].Id" \
        --output text 2>/dev/null || true)"

    if [[ -z "$INSTANCE_ID" || "$INSTANCE_ID" == "None" ]]; then
        fail "No EC2 instances found in environment '$ENV_NAME'"
    else
        echo "Running read-only checks on instance: $INSTANCE_ID"
        REMOTE_CMD="$(cat <<'REMOTE_EOF'
set -euo pipefail
echo "CHECK_START"

# 1. real_ip dynamic file
if [[ -s /etc/nginx/conf.d/elasticbeanstalk/00-real-ip.conf ]] && grep -qE '^set_real_ip_from [0-9.]+/[0-9]+;$' /etc/nginx/conf.d/elasticbeanstalk/00-real-ip.conf; then
    echo "PASS:real_ip_conf=$(cat /etc/nginx/conf.d/elasticbeanstalk/00-real-ip.conf)"
else
    echo "FAIL:real_ip_conf missing or invalid"
fi

# 2. CA bundles
[[ -s /etc/pki/rds/global-bundle.pem ]] && echo "PASS:rds_ca_bundle" || echo "FAIL:rds_ca_bundle missing"
[[ -s /etc/pki/tls/certs/ca-bundle.crt ]] && echo "PASS:system_ca_bundle" || echo "FAIL:system_ca_bundle missing"

# 3. sys-test.php absent
if [[ -e /var/app/current/sys-test.php || -e /var/app/current/public/sys-test.php ]]; then
    echo "FAIL:sys_test_php_exists_on_disk"
else
    echo "PASS:sys_test_php_absent"
fi

# 4. EFS mount, write & flock check as webapp
if mountpoint -q /mnt/moodledata; then
    TMP_EFS="$(sudo -u webapp mktemp /mnt/moodledata/.verify-XXXXXX)"
    rm -f "$TMP_EFS"
    LOCK_TEST="/mnt/moodledata/.verify-lock"
    sudo -u webapp flock -n "$LOCK_TEST" true
    rm -f "$LOCK_TEST"
    echo "PASS:efs_mount_write_flock"
else
    echo "FAIL:efs_not_mounted"
fi

# 5. Services & nginx -t
systemctl is-active --quiet nginx && systemctl is-active --quiet php-fpm && nginx -t >/dev/null 2>&1 \
    && echo "PASS:nginx_and_php_fpm" || echo "FAIL:nginx_or_php_fpm"

# 6. Load EB env properties (never print secrets!)
eval "$(/opt/elasticbeanstalk/bin/get-config environment | python3 -c '
import json, re, shlex, sys
for k, v in json.load(sys.stdin).items():
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
        print(f"export {k}={shlex.quote(str(v))}")
')"

# 7. Verified PHP TLS checks for Aurora MySQL & ElastiCache Redis
php <<'PHP'
<?php
// Redis verified TLS + AUTH + PING
$rh = getenv('MOODLE_REDIS_HOST');
$ra = getenv('MOODLE_REDIS_AUTH') ?: '';
if (!$rh) {
    echo "FAIL:redis_host_unset\n";
} elseif (!class_exists('Redis')) {
    echo "FAIL:php_redis_ext_missing\n";
} else {
    $ctx = ['stream' => ['cafile' => '/etc/pki/tls/certs/ca-bundle.crt', 'verify_peer' => true, 'verify_peer_name' => true]];
    $r = new Redis();
    try {
        $ok = @$r->connect("tls://{$rh}", 6379, 5, null, 0, 0, $ctx);
        if (!$ok) {
            echo "FAIL:redis_tls_connect\n";
        } else {
            $authed = ($ra === '') ? true : @$r->auth($ra);
            echo ($authed && @$r->ping()) ? "PASS:redis_verified_tls_auth_ping\n" : "FAIL:redis_auth_or_ping\n";
        }
    } catch (Throwable $e) {
        echo "FAIL:redis_exception:" . $e->getMessage() . "\n";
    }
}

// Aurora MySQL verified TLS + Ssl_cipher
$dh = getenv('MOODLE_DB_HOST');
$dn = getenv('MOODLE_DB_NAME') ?: 'moodle';
$du = getenv('MOODLE_DB_USER');
$dp = getenv('MOODLE_DB_PASS');
if (!$dh) {
    echo "FAIL:db_host_unset\n";
} else {
    mysqli_report(MYSQLI_REPORT_OFF);
    $m = mysqli_init();
    $m->options(MYSQLI_OPT_CONNECT_TIMEOUT, 5);
    $m->ssl_set(null, null, '/etc/pki/rds/global-bundle.pem', null, null);
    if (@$m->real_connect($dh, $du, $dp, $dn, 3306, null, MYSQLI_CLIENT_SSL | MYSQLI_CLIENT_SSL_VERIFY_SERVER_CERT)) {
        $res = $m->query("SHOW SESSION STATUS LIKE 'Ssl_cipher'");
        $row = $res ? $res->fetch_row() : null;
        $cipher = $row[1] ?? '';
        echo ($cipher !== '') ? "PASS:aurora_verified_tls_cipher={$cipher}\n" : "FAIL:aurora_empty_ssl_cipher\n";
        $m->close();
    } else {
        echo "FAIL:aurora_verified_tls_connect:" . mysqli_connect_error() . "\n";
    }

    // Confirm plaintext connection is refused when require_secure_transport=ON
    $mp = mysqli_init();
    $mp->options(MYSQLI_OPT_CONNECT_TIMEOUT, 5);
    if (@$mp->real_connect($dh, $du, $dp, $dn, 3306)) {
        echo "WARN:aurora_plaintext_allowed\n";
        $mp->close();
    } else {
        echo "PASS:aurora_plaintext_rejected\n";
    }
}
PHP
echo "CHECK_END"
REMOTE_EOF
)"
        PARAMS_JSON="$(printf '%s' "$REMOTE_CMD" | python3 - <<'PY'
import json, sys
print(json.dumps({"commands": [sys.stdin.read()]}))
PY
)"
        CMD_ID="$(aws ssm send-command \
            --region "$REGION" \
            --instance-ids "$INSTANCE_ID" \
            --document-name "AWS-RunShellScript" \
            --comment "Read-only Moodle verification (03-verify-stack.sh)" \
            --parameters "$PARAMS_JSON" \
            --query "Command.CommandId" \
            --output text)"

        aws ssm wait command-executed --region "$REGION" --command-id "$CMD_ID" --instance-id "$INSTANCE_ID" || true
        OUT="$(aws ssm get-command-invocation --region "$REGION" --command-id "$CMD_ID" --instance-id "$INSTANCE_ID" --output json)"
        CMD_STATUS="$(echo "$OUT" | jq -r '.Status')"
        STDOUT="$(echo "$OUT" | jq -r '.StandardOutputContent // ""')"
        STDERR="$(echo "$OUT" | jq -r '.StandardErrorContent // ""')"

        if [[ "$CMD_STATUS" != "Success" ]]; then
            fail "SSM command status: $CMD_STATUS"
            [[ -n "$STDERR" ]] && echo "$STDERR" >&2
        else
            while IFS= read -r line; do
                case "$line" in
                    PASS:*) pass "SSM ${line#PASS:}" ;;
                    WARN:*) warn "SSM ${line#WARN:}" ;;
                    FAIL:*) fail "SSM ${line#FAIL:}" ;;
                esac
            done <<< "$STDOUT"
        fi
    fi
fi

echo ""
echo "======================================================================"
printf 'Verification Result: %d PASS | %d WARN | %d FAIL\n' "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT"
echo "======================================================================"

if [[ "$FAIL_COUNT" -gt 0 ]]; then
    exit 1
fi
if [[ "$STRICT" -eq 1 && "$WARN_COUNT" -gt 0 ]]; then
    exit 1
fi
exit 0
