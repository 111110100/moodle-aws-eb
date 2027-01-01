#!/usr/bin/env bash
# ==============================================================================
# 01-provision-infra.sh
# Idempotent AWS infrastructure provisioning for Moodle 5.2 (MOODLE_502_STABLE)
# on Elastic Beanstalk (Amazon Linux 2023 / PHP 8.3), Aurora Serverless v2
# (MySQL 8.4), ElastiCache Redis (Multi-AZ TLS), EFS, S3, ACM, ALB mTLS,
# Cloudflare IP prefix list, SES SMTP, and GitHub Actions OIDC.
#
# Safety:
#   - Defaults to a non-production environment (MaruMoodle-Staging).
#   - Refuses to mutate any environment matching *prod* without --allow-prod.
#   - Never generates static IAM keys for GitHub Actions (OIDC only).
#   - Serializes all JSON payloads with python3 json.dumps (no interpolation).
#   - Never writes secrets to stdout or log files.
# ==============================================================================
set -euo pipefail
umask 077

SCRIPT_NAME="$(basename "$0")"
LOG_FILE="${LOG_FILE:-moodle_infra_provision.log}"
STATE_DIR="${STATE_DIR:-.rebuild-state}"
STATE_FORMAT="${STATE_FORMAT:-both}"
TMP_DIR="$(mktemp -d)"

cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# ------------------------------------------------------------------------------
# Defaults (safe staging baseline; override via --config, flags, or env vars)
# ------------------------------------------------------------------------------
REGION="${AWS_REGION:-ap-southeast-2}"
APP_NAME="${APP_NAME:-MaruMoodleLMS}"
ENV_NAME="${ENV_NAME:-MaruMoodle-Staging}"
DOMAIN_NAME="${DOMAIN_NAME:-staging.learn.maruacademy.com.au}"
WWWROOT="${WWWROOT:-}"
MOODLE_BRANCH="${MOODLE_BRANCH:-MOODLE_502_STABLE}"
DB_NAME="${DB_NAME:-moodle}"
DB_USERNAME="${DB_USERNAME:-moodleadmin}"
DB_REQUIRE_TLS="${DB_REQUIRE_TLS:-ON}"
AURORA_ENGINE_VERSION="${AURORA_ENGINE_VERSION:-}"
AURORA_MIN_ACU="${AURORA_MIN_ACU:-0.5}"
AURORA_MAX_ACU="${AURORA_MAX_ACU:-16.0}"
REDIS_NODE_TYPE="${REDIS_NODE_TYPE:-cache.t4g.micro}"
INSTANCE_TYPES="${INSTANCE_TYPES:-t4g.medium,c7g.large}"
MIN_SIZE="${MIN_SIZE:-}"
MAX_SIZE="${MAX_SIZE:-10}"
BACKUP_RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-7}"
EB_STACK_NAME="${EB_STACK_NAME:-}"
VPC_ID="${VPC_ID:-}"
EC2_SUBNET_IDS="${EC2_SUBNET_IDS:-}"
DB_SUBNET_IDS="${DB_SUBNET_IDS:-}"
ALB_SUBNET_IDS="${ALB_SUBNET_IDS:-}"
VPC_NAME="${VPC_NAME:-}"
VPC_CIDR="${VPC_CIDR:-}"
VPC_PUB_CIDR_1="${VPC_PUB_CIDR_1:-}"
VPC_PUB_CIDR_2="${VPC_PUB_CIDR_2:-}"
VPC_DB_CIDR_1="${VPC_DB_CIDR_1:-}"
VPC_DB_CIDR_2="${VPC_DB_CIDR_2:-}"
VPC_AZS="${VPC_AZS:-}"
ASSOCIATE_PUBLIC_IP="${ASSOCIATE_PUBLIC_IP:-true}"
USE_DEFAULT_VPC=0
KMS_KEY_ID="${KMS_KEY_ID:-}"
GITHUB_REPO="${GITHUB_REPO:-}"
GITHUB_ENV="${GITHUB_ENV:-}"
MTLS_CA_FILE="${MTLS_CA_FILE:-}"
ORIGIN_HEADER_NAME="${ORIGIN_HEADER_NAME:-X-Origin-Verify}"
ORIGIN_HEADER_SECRETS="${ORIGIN_HEADER_SECRETS:-}"
ENABLE_CF_PREFIX_LIST=0
ENABLE_IPV6_CF=0
LOCK_HOST_HEADER=1
SKIP_SES=0
STORE_SSM=0
ROTATE_SECRETS=0
ALLOW_PROD=0
DRY_RUN=0
ONLY_STEPS=""
SKIP_STEPS=""
CONFIG_FILE=""

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME [options]

Options:
  --config FILE                  Source variable overrides from FILE
  --env NAME                     EB environment name (default: MaruMoodle-Staging)
  --app NAME                     EB application name (default: MaruMoodleLMS)
  --region REGION                AWS region (default: ap-southeast-2)
  --domain FQDN                  Public domain (default: staging.learn.maruacademy.com.au)
  --wwwroot URL                  Moodle https:// URL (default: https://<domain>)
  --branch BRANCH                Git branch for OIDC trust (default: MOODLE_502_STABLE)
  --github-repo OWNER/REPO       GitHub repo for OIDC deploy role (recommended)
  --github-env NAME              Optional GitHub Environment for OIDC sub lock
  --vpc-id VPC_ID                Reuse an existing VPC instead of creating a custom VPC
  --vpc-name NAME                Custom VPC Name tag (default: moodle-<env-slug>-vpc)
  --vpc-cidr CIDR                CIDR for created VPC (default: 10.42.0.0/16 non-prod, 10.43.0.0/16 prod)
  --use-default-vpc              Use the account default VPC instead of creating a custom VPC
  --ec2-subnet-ids ID1,ID2       Comma-separated EC2 subnets (defaults to created public subnets)
  --db-subnet-ids ID1,ID2        Comma-separated Aurora/Redis/EFS subnets (defaults to isolated data subnets)
  --alb-subnet-ids ID1,ID2       Comma-separated public ALB subnets (defaults to created public subnets)
  --associate-public-ip BOOL     Assign public IPv4 to EB EC2 instances: true|false (default: true)
  --kms-key-id ARN_OR_ID         Optional customer-managed KMS key for encryption at rest
  --mtls-ca-file PATH            Custom CA PEM for Cloudflare Authenticated Origin Pulls (ALB mTLS)
  --origin-header-secrets S1,S2  Up to 3 comma-separated secret values for ALB header stopgap
  --origin-header-name NAME      Header name for stopgap check (default: X-Origin-Verify)
  --enable-cf-prefix-list        Fetch Cloudflare IPv4 CIDRs and restrict ALB SG port 443
  --enable-ipv6-cf               Also manage Cloudflare IPv6 prefix list (requires IPv6 VPC/ALB)
  --no-lock-host-header          Disable default ALB Host header allow + 403 reject rule
  --db-require-tls ON|OFF        Aurora require_secure_transport (default: ON)
  --aurora-version VER           Pin Aurora MySQL 8.4 engine version (auto-resolved if unset)
  --eb-stack NAME                Pin EB AL2023 PHP 8.3 solution stack (auto-resolved if unset)
  --min-instances N              ASG MinSize (default: 1 for staging/dev, 2 otherwise)
  --max-instances N              ASG MaxSize (default: 10)
  --backup-retention DAYS        Aurora backup retention days (default: 7)
  --store-ssm                    Also store DB/Redis secrets in SSM Parameter Store (SecureString)
  --rotate-secrets               Generate new DB/Redis passwords even when resources exist
  --skip-ses                     Skip SES SMTP identity and IAM user creation
  --only s1,s2                   Run only selected steps
  --skip s1,s2                   Skip selected steps
  --allow-prod                   Required when --env matches *prod*
  --state-format FMT             State output format: env|json|both (default: both)
  --dry-run                      Print actions without mutating AWS
  -h, --help                     Show this help

Available steps:
  vpc,iam,oidc,s3,security-groups,efs,redis,aurora,acm,cf-prefix,ses,eb,network-bind,alb-lock,ssm,state
EOF
}

# Parse CLI arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --config) CONFIG_FILE="$2"; shift 2 ;;
        --env) ENV_NAME="$2"; shift 2 ;;
        --app) APP_NAME="$2"; shift 2 ;;
        --region) REGION="$2"; shift 2 ;;
        --domain) DOMAIN_NAME="$2"; shift 2 ;;
        --wwwroot) WWWROOT="$2"; shift 2 ;;
        --branch) MOODLE_BRANCH="$2"; shift 2 ;;
        --github-repo) GITHUB_REPO="$2"; shift 2 ;;
        --github-env) GITHUB_ENV="$2"; shift 2 ;;
        --vpc-id) VPC_ID="$2"; shift 2 ;;
        --vpc-name) VPC_NAME="$2"; shift 2 ;;
        --vpc-cidr) VPC_CIDR="$2"; shift 2 ;;
        --use-default-vpc) USE_DEFAULT_VPC=1; shift ;;
        --associate-public-ip) ASSOCIATE_PUBLIC_IP="$2"; shift 2 ;;
        --ec2-subnet-ids) EC2_SUBNET_IDS="$2"; shift 2 ;;
        --db-subnet-ids) DB_SUBNET_IDS="$2"; shift 2 ;;
        --alb-subnet-ids) ALB_SUBNET_IDS="$2"; shift 2 ;;
        --kms-key-id) KMS_KEY_ID="$2"; shift 2 ;;
        --mtls-ca-file) MTLS_CA_FILE="$2"; shift 2 ;;
        --origin-header-secrets) ORIGIN_HEADER_SECRETS="$2"; shift 2 ;;
        --origin-header-name) ORIGIN_HEADER_NAME="$2"; shift 2 ;;
        --enable-cf-prefix-list) ENABLE_CF_PREFIX_LIST=1; shift ;;
        --enable-ipv6-cf) ENABLE_IPV6_CF=1; shift ;;
        --no-lock-host-header) LOCK_HOST_HEADER=0; shift ;;
        --db-require-tls) DB_REQUIRE_TLS="${2^^}"; shift 2 ;;
        --aurora-version) AURORA_ENGINE_VERSION="$2"; shift 2 ;;
        --eb-stack) EB_STACK_NAME="$2"; shift 2 ;;
        --min-instances) MIN_SIZE="$2"; shift 2 ;;
        --max-instances) MAX_SIZE="$2"; shift 2 ;;
        --backup-retention) BACKUP_RETENTION_DAYS="$2"; shift 2 ;;
        --store-ssm) STORE_SSM=1; shift ;;
        --rotate-secrets) ROTATE_SECRETS=1; shift ;;
        --skip-ses) SKIP_SES=1; shift ;;
        --only) ONLY_STEPS="$2"; shift 2 ;;
        --skip) SKIP_STEPS="$2"; shift 2 ;;
        --allow-prod) ALLOW_PROD=1; shift ;;
        --state-format) STATE_FORMAT="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

if [[ -n "$CONFIG_FILE" ]]; then
    [[ -f "$CONFIG_FILE" ]] || { echo "ERROR: Config file not found: $CONFIG_FILE" >&2; exit 1; }
    # shellcheck disable=SC1090
    source "$CONFIG_FILE"
fi

# ------------------------------------------------------------------------------
# Logging & helpers
# ------------------------------------------------------------------------------
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"

log()  { printf '[%s] [INFO]  %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$LOG_FILE"; }
warn() { printf '[%s] [WARN]  %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$LOG_FILE" >&2; }
die()  { printf '[%s] [ERROR] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" | tee -a "$LOG_FILE" >&2; exit 1; }

run_aws() {
    if [[ "$DRY_RUN" -eq 1 ]]; then
        log "[DRY-RUN] aws $*"
        return 0
    fi
    aws "$@"
}

should_run() {
    local step="$1"
    if [[ -n "$ONLY_STEPS" ]]; then
        [[ ",${ONLY_STEPS}," == *",${step},"* ]] || return 1
    fi
    if [[ -n "$SKIP_STEPS" ]]; then
        [[ ",${SKIP_STEPS}," == *",${step},"* ]] && return 1
    fi
    return 0
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "Required tool '$1' is not installed."
}

gen_secret() {
    local length="${1:-32}"
    python3 - "$length" <<'PY'
import secrets, string, sys
length = int(sys.argv[1])
# Safe for MySQL, ElastiCache auth-token (16-128 chars), shell, and URI contexts
alphabet = string.ascii_letters + string.digits + "-_!#^*+="
print("".join(secrets.choice(alphabet) for _ in range(length)))
PY
}

# ------------------------------------------------------------------------------
# Preflight validation
# ------------------------------------------------------------------------------
export AWS_PAGER=""
for cmd in jq python3 curl openssl; do
    require_cmd "$cmd"
done
if [[ "$DRY_RUN" -eq 0 ]]; then
    require_cmd aws
elif ! command -v aws >/dev/null 2>&1; then
    warn "aws CLI not found (continuing because --dry-run is enabled)."
fi

[[ -n "$WWWROOT" ]] || WWWROOT="https://${DOMAIN_NAME}"
[[ "$WWWROOT" == https://* ]] || die "WWWROOT must use https:// (got: $WWWROOT)"
[[ "$DB_REQUIRE_TLS" == "ON" || "$DB_REQUIRE_TLS" == "OFF" ]] || die "--db-require-tls must be ON or OFF"
[[ "$BACKUP_RETENTION_DAYS" -ge 1 && "$BACKUP_RETENTION_DAYS" -le 35 ]] || die "--backup-retention must be 1..35"
[[ "$DOMAIN_NAME" =~ ^[A-Za-z0-9.-]+$ ]] || die "Invalid DOMAIN_NAME: $DOMAIN_NAME"
[[ "$ASSOCIATE_PUBLIC_IP" == "true" || "$ASSOCIATE_PUBLIC_IP" == "false" ]] || die "--associate-public-ip must be true or false"

# Guard against accidental production changes
if [[ "${ENV_NAME,,}" == *prod* && "$ALLOW_PROD" -ne 1 ]]; then
    die "ENV_NAME='$ENV_NAME' looks like production. Re-run with --allow-prod to proceed."
fi

if [[ -z "$MIN_SIZE" ]]; then
    if [[ "${ENV_NAME,,}" == *staging* || "${ENV_NAME,,}" == *dev* || "${ENV_NAME,,}" == *test* ]]; then
        MIN_SIZE=1
    else
        MIN_SIZE=2
    fi
fi

if [[ -n "$MTLS_CA_FILE" && ! -s "$MTLS_CA_FILE" ]]; then
    die "--mtls-ca-file '$MTLS_CA_FILE' does not exist or is empty."
fi

ENV_SLUG="$(printf '%s' "$ENV_NAME" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//')"
[[ -n "$ENV_SLUG" ]] || die "Could not derive resource slug from ENV_NAME='$ENV_NAME'"

# Resource identifiers (scoped per environment slug to isolate staging vs prod)
EC2_ROLE_NAME="${EC2_ROLE_NAME:-moodle-eb-ec2-role-${ENV_SLUG}}"
EC2_PROFILE_NAME="${EC2_PROFILE_NAME:-$EC2_ROLE_NAME}"
EB_SERVICE_ROLE_NAME="${EB_SERVICE_ROLE_NAME:-moodle-eb-service-role-${ENV_SLUG}}"
OIDC_ROLE_NAME="${OIDC_ROLE_NAME:-github-actions-moodle-deploy-${ENV_SLUG}}"
SES_USER_NAME="${SES_USER_NAME:-moodle-ses-smtp-${ENV_SLUG}}"
DB_CLUSTER_ID="${DB_CLUSTER_ID:-moodle-${ENV_SLUG}-db}"
DB_INSTANCE_ID="${DB_INSTANCE_ID:-moodle-${ENV_SLUG}-db-1}"
DB_PARAM_GROUP="${DB_PARAM_GROUP:-moodle-${ENV_SLUG}-aurora84-params}"
DB_SUBNET_GROUP="${DB_SUBNET_GROUP:-moodle-${ENV_SLUG}-db-subnets}"
REDIS_ID="${REDIS_ID:-moodle-${ENV_SLUG}-redis}"
REDIS_SUBNET_GROUP="${REDIS_SUBNET_GROUP:-moodle-${ENV_SLUG}-redis-subnets}"
EFS_TOKEN="${EFS_TOKEN:-moodle-efs-${ENV_SLUG}}"
TRUST_STORE_NAME="${TRUST_STORE_NAME:-moodle-${ENV_SLUG}-cf-mtls}"
CF_PL_V4_NAME="${CF_PL_V4_NAME:-cloudflare-ipv4-${ENV_SLUG}}"
CF_PL_V6_NAME="${CF_PL_V6_NAME:-cloudflare-ipv6-${ENV_SLUG}}"
STATE_FILE="${STATE_DIR}/${ENV_SLUG}.env"
VPC_NAME="${VPC_NAME:-moodle-${ENV_SLUG}-vpc}"
VPC_MANAGED_BY="01-provision-infra.sh"
if [[ -z "$VPC_CIDR" ]]; then
    if [[ "${ENV_NAME,,}" == *prod* ]]; then
        VPC_CIDR="10.43.0.0/16"
    else
        VPC_CIDR="10.42.0.0/16"
    fi
fi
if [[ "$USE_DEFAULT_VPC" -eq 0 && -z "$VPC_ID" ]]; then
    if [[ -z "$VPC_PUB_CIDR_1" || -z "$VPC_PUB_CIDR_2" || -z "$VPC_DB_CIDR_1" || -z "$VPC_DB_CIDR_2" ]]; then
        _derived_cidrs="$(python3 - "$VPC_CIDR" <<'PY'
import ipaddress, sys
net = ipaddress.IPv4Network(sys.argv[1], strict=True)
if net.prefixlen > 22:
    sys.exit(f"VPC_CIDR {net} is too small; need /22 or larger (e.g. /16).")
if net.prefixlen == 16:
    b = str(net.network_address).split(".")
    print(f"{b[0]}.{b[1]}.1.0/24 {b[0]}.{b[1]}.2.0/24 {b[0]}.{b[1]}.11.0/24 {b[0]}.{b[1]}.12.0/24")
else:
    subs = list(net.subnets(new_prefix=24))
    print(f"{subs[0]} {subs[1]} {subs[2]} {subs[3]}")
PY
        )" || die "Invalid VPC_CIDR '$VPC_CIDR'"
        read -r _p1 _p2 _d1 _d2 <<< "$_derived_cidrs"
        VPC_PUB_CIDR_1="${VPC_PUB_CIDR_1:-$_p1}"
        VPC_PUB_CIDR_2="${VPC_PUB_CIDR_2:-$_p2}"
        VPC_DB_CIDR_1="${VPC_DB_CIDR_1:-$_d1}"
        VPC_DB_CIDR_2="${VPC_DB_CIDR_2:-$_d2}"
    fi
fi

# Verify AWS credentials
if [[ "$DRY_RUN" -eq 0 ]]; then
    ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
    log "AWS Account: $ACCOUNT_ID | Region: $REGION | Env: $ENV_NAME (slug: $ENV_SLUG)"
else
    ACCOUNT_ID="000000000000"
    log "[DRY-RUN] Region: $REGION | Env: $ENV_NAME (slug: $ENV_SLUG)"
fi

S3_BUCKET_NAME="${S3_BUCKET_NAME:-maru-moodle-${ENV_SLUG}-${ACCOUNT_ID}-${REGION}}"
# Enforce S3 63-char limit cleanly
if [[ "${#S3_BUCKET_NAME}" -gt 63 ]]; then
    S3_BUCKET_NAME="${S3_BUCKET_NAME:0:63}"
    S3_BUCKET_NAME="${S3_BUCKET_NAME%-}"
fi
EB_DEPLOY_BUCKET="elasticbeanstalk-${REGION}-${ACCOUNT_ID}"

# State variables resolved across steps
OIDC_ROLE_ARN=""
EFS_ID=""
IGW_ID=""
PUB_RT_ID=""
DATA_RT_ID=""
S3_VPCE_ID=""
DB_SUBNET_LIST=""
REDIS_HOST=""
DB_HOST=""
CERT_ARN=""
RDS_SG_ID=""
REDIS_SG_ID=""
EFS_SG_ID=""
EB_EC2_SG_ID=""
EB_ALB_SG_ID=""
ALB_ARN=""
ALB_DNS_NAME=""
LISTENER_443_ARN=""
TRUST_STORE_ARN=""
CF_PL_V4_ID=""
CF_PL_V6_ID=""
DELETION_PROTECTION_FLAG="--no-deletion-protection"
if [[ "${ENV_NAME,,}" == *prod* ]]; then
    DELETION_PROTECTION_FLAG="--deletion-protection"
fi

# Generate strong secrets only if unset (never logged!)
DB_PASSWORD="${DB_PASSWORD:-}"
REDIS_AUTH_TOKEN="${REDIS_AUTH_TOKEN:-}"
NEW_DB_PASS=0
NEW_REDIS_AUTH=0
if [[ -z "$DB_PASSWORD" ]]; then
    DB_PASSWORD="$(gen_secret 28)"
    NEW_DB_PASS=1
fi
if [[ -z "$REDIS_AUTH_TOKEN" ]]; then
    REDIS_AUTH_TOKEN="$(gen_secret 40)"
    NEW_REDIS_AUTH=1
fi

# ------------------------------------------------------------------------------
# Module 0: Least-Cost Custom VPC (no NAT Gateway, isolated data tier, S3 GW)
# ------------------------------------------------------------------------------
_vpc_tags_spec() {
    local rtype="$1" name="$2"
    printf 'ResourceType=%s,Tags=[{Key=Name,Value=%s},{Key=Application,Value=%s},{Key=Environment,Value=%s},{Key=ManagedBy,Value=%s}]' \
        "$rtype" "$name" "$APP_NAME" "$ENV_NAME" "$VPC_MANAGED_BY"
}

_ensure_subnet() {
    local name="$1" cidr="$2" az="$3" tier="$4" sid=""
    sid="$(aws ec2 describe-subnets --region "$REGION" \
        --filters "Name=vpc-id,Values=$VPC_ID" "Name=tag:Name,Values=$name" \
        --query "Subnets[0].SubnetId" --output text)"
    if [[ -z "$sid" || "$sid" == "None" ]]; then
        sid="$(aws ec2 create-subnet --region "$REGION" \
            --vpc-id "$VPC_ID" --cidr-block "$cidr" --availability-zone "$az" \
            --tag-specifications "ResourceType=subnet,Tags=[{Key=Name,Value=$name},{Key=Tier,Value=$tier},{Key=Application,Value=$APP_NAME},{Key=Environment,Value=$ENV_NAME},{Key=ManagedBy,Value=$VPC_MANAGED_BY}]" \
            --query "Subnet.SubnetId" --output text)"
        log "Created $tier subnet: $name ($sid, $cidr,$az)" >&2
    fi
    aws ec2 modify-subnet-attribute --region "$REGION" \
        --subnet-id "$sid" --no-map-public-ip-on-launch >>"$LOG_FILE"
    printf '%s\n' "$sid"
}

_ensure_rt() {
    local name="$1" rtid=""
    rtid="$(aws ec2 describe-route-tables --region "$REGION" \
        --filters "Name=vpc-id,Values=$VPC_ID" "Name=tag:Name,Values=$name" \
        --query "RouteTables[0].RouteTableId" --output text)"
    if [[ -z "$rtid" \vert{}\vert{} "$rtid" == "None" ]]; then
        rtid="$(aws ec2 create-route-table --region "$REGION" \
            --vpc-id "$VPC_ID" --tag-specifications "$(_vpc_tags_spec route-table "$name")" \
            --query "RouteTable.RouteTableId" --output text)"
        log "Created route table: $name ($rtid)" >&2
    fi
    printf '%s\n' "$rtid"
}

_ensure_rt_assoc() {
    local rtid="$1" sid="$2" existing_rt="" assoc_id=""
    existing_rt="$(aws ec2 describe-route-tables --region "$REGION" \
        --filters "Name=association.subnet-id,Values=$sid" \
        --query "RouteTables[0].RouteTableId" --output text)"
    if [[ "$existing_rt" == "$rtid" ]]; then
        return 0
    elif [[ -n "$existing_rt" && "$existing_rt" != "None" ]]; then
        assoc_id="$(aws ec2 describe-route-tables --region "$REGION" \
            --route-table-ids "$existing_rt" \
            --query "RouteTables[0].Associations[?SubnetId=='$sid'].RouteTableAssociationId | [0]" \
            --output text)"
        aws ec2 replace-route-table-association --region "$REGION" \
            --association-id "$assoc_id" --route-table-id "$rtid" >>"$LOG_FILE"
    else
        aws ec2 associate-route-table --region "$REGION" \
            --route-table-id "$rtid" --subnet-id "$sid" >>"$LOG_FILE"
    fi
}

step_vpc() {
    log "0. Ensuring VPC & network layout..."
    if [[ "$DRY_RUN" -eq 1 ]]; then
        VPC_ID="${VPC_ID:-vpc-dryrun}"
        IGW_ID="igw-dryrun"
        PUB_RT_ID="rtb-pub-dryrun"
        DATA_RT_ID="rtb-data-dryrun"
        S3_VPCE_ID="vpce-s3-dryrun"
        EC2_SUBNET_IDS="${EC2_SUBNET_IDS:-subnet-pub-dryrun-a,subnet-pub-dryrun-b}"
        ALB_SUBNET_IDS="${ALB_SUBNET_IDS:-$EC2_SUBNET_IDS}"
        DB_SUBNET_IDS="${DB_SUBNET_IDS:-subnet-db-dryrun-a,subnet-db-dryrun-b}"
        DB_SUBNET_LIST="${DB_SUBNET_IDS//,/ }"
        VPC_AZS="${REGION}a,${REGION}b"
        return 0
    fi
    if [[ "$USE_DEFAULT_VPC" -eq 1 || -n "$VPC_ID" ]]; then
        load_vpc_ids
        return 0
    fi
    VPC_ID="$(aws ec2 describe-vpcs --region "$REGION" \
        --filters "Name=tag:Name,Values=$VPC_NAME" "Name=tag:ManagedBy,Values=$VPC_MANAGED_BY" "Name=state,Values=available" \
        --query "Vpcs[0].VpcId" --output text)"
    if [[ -z "$VPC_ID" || "$VPC_ID" == "None" ]]; then
        VPC_ID="$(aws ec2 create-vpc --region "$REGION" --cidr-block "$VPC_CIDR" \
            --tag-specifications "$(_vpc_tags_spec vpc "$VPC_NAME")" \
            --query "Vpc.VpcId" --output text)"
        log "Created custom VPC: $VPC_NAME ($VPC_ID, $VPC_CIDR)"
    else
        log "Reusing custom VPC: $VPC_NAME ($VPC_ID)"
    fi
    # AWS requires enableDnsSupport and enableDnsHostnames in separate calls
    aws ec2 modify-vpc-attribute --vpc-id "$VPC_ID" --region "$REGION" --enable-dns-support '{"Value":true}'
    aws ec2 modify-vpc-attribute --vpc-id "$VPC_ID" --region "$REGION" --enable-dns-hostnames '{"Value":true}'
    local az_out az1 az2
    az_out="$(aws ec2 describe-availability-zones --region "$REGION" \
        --filters "Name=state,Values=available" "Name=zone-type,Values=availability-zone" \
        --query "sort_by(AvailabilityZones,&ZoneName)[0:2].ZoneName" --output text)"
    read -r az1 az2 <<< "$az_out"
    [[ -n "${az1:-}" && -n "${az2:-}" ]] || die "Could not resolve 2 AZs in $REGION."
    VPC_AZS="${az1},${az2}"
    IGW_ID="$(aws ec2 describe-internet-gateways --region "$REGION" \
        --filters "Name=attachment.vpc-id,Values=$VPC_ID" \
        --query "InternetGateways[0].InternetGatewayId" --output text)"
    if [[ -z "$IGW_ID" || "$IGW_ID" == "None" ]]; then
        IGW_ID="$(aws ec2 create-internet-gateway --region "$REGION" \
            --tag-specifications "$(_vpc_tags_spec internet-gateway "${VPC_NAME}-igw")" \
            --query "InternetGateway.InternetGatewayId" --output text)"
        aws ec2 attach-internet-gateway --region "$REGION" \
            --internet-gateway-id "$IGW_ID" --vpc-id "$VPC_ID"
        log "Created & attached IGW: $IGW_ID"
    fi
    local pub1 pub2 db1 db2
    pub1="$(_ensure_subnet "${VPC_NAME}-pub-${az1}"  "$VPC_PUB_CIDR_1" "$az1" "public")"
    pub2="$(_ensure_subnet "${VPC_NAME}-pub-${az2}"  "$VPC_PUB_CIDR_2" "$az2" "public")"
    db1="$(_ensure_subnet  "${VPC_NAME}-data-${az1}" "$VPC_DB_CIDR_1"  "$az1" "data")"
    db2="$(_ensure_subnet  "${VPC_NAME}-data-${az2}" "$VPC_DB_CIDR_2"  "$az2" "data")"
    PUB_RT_ID="$(_ensure_rt "${VPC_NAME}-pub-rt")"
    DATA_RT_ID="$(_ensure_rt "${VPC_NAME}-data-rt")"
    local has_igw_route
    has_igw_route="$(aws ec2 describe-route-tables --region "$REGION" --route-table-ids "$PUB_RT_ID" \
        --query "RouteTables[0].Routes[?DestinationCidrBlock=='0.0.0.0/0'].GatewayId | [0]" --output text)"
    if [[ "$has_igw_route" != "$IGW_ID" ]]; then
        if [[ -n "$has_igw_route" && "$has_igw_route" != "None" ]]; then
            aws ec2 replace-route --region "$REGION" --route-table-id "$PUB_RT_ID" \
                --destination-cidr-block "0.0.0.0/0" --gateway-id "$IGW_ID" >>"$LOG_FILE"
        else
            aws ec2 create-route --region "$REGION" --route-table-id "$PUB_RT_ID" \
                --destination-cidr-block "0.0.0.0/0" --gateway-id "$IGW_ID" >>"$LOG_FILE"
        fi
    fi
    _ensure_rt_assoc "$PUB_RT_ID"  "$pub1"
    _ensure_rt_assoc "$PUB_RT_ID"  "$pub2"
    _ensure_rt_assoc "$DATA_RT_ID" "$db1"
    _ensure_rt_assoc "$DATA_RT_ID" "$db2"
    # Free S3 Gateway endpoint on both route tables (no NAT Gateway, no paid Interface endpoints)
    S3_VPCE_ID="$(aws ec2 describe-vpc-endpoints --region "$REGION" \
        --filters "Name=vpc-id,Values=$VPC_ID" "Name=service-name,Values=com.amazonaws.${REGION}.s3" "Name=vpc-endpoint-type,Values=Gateway" \
        --query "VpcEndpoints[0].VpcEndpointId" --output text)"
    if [[ -z "$S3_VPCE_ID" || "$S3_VPCE_ID" == "None" ]]; then
        S3_VPCE_ID="$(aws ec2 create-vpc-endpoint --region "$REGION" \
            --vpc-id "$VPC_ID" --vpc-endpoint-type Gateway \
            --service-name "com.amazonaws.${REGION}.s3" \
            --route-table-ids "$PUB_RT_ID" "$DATA_RT_ID" \
            --tag-specifications "$(_vpc_tags_spec vpc-endpoint "${VPC_NAME}-s3-gw")" \
            --query "VpcEndpoint.VpcEndpointId" --output text)"
        log "Created S3 Gateway VPC endpoint: $S3_VPCE_ID"
    else
        local rtid attached
        for rtid in "$PUB_RT_ID" "$DATA_RT_ID"; do
            attached="$(aws ec2 describe-vpc-endpoints --region "$REGION" --vpc-endpoint-ids "$S3_VPCE_ID" \
                --query "VpcEndpoints[0].RouteTableIds[?@=='$rtid'] | [0]" --output text)"
            if [[ -z "$attached" || "$attached" == "None" ]]; then
                aws ec2 modify-vpc-endpoint --region "$REGION" \
                    --vpc-endpoint-id "$S3_VPCE_ID" --add-route-table-ids "$rtid" >>"$LOG_FILE"
            fi
        done
    fi
    EC2_SUBNET_IDS="${EC2_SUBNET_IDS:-${pub1},${pub2}}"
    ALB_SUBNET_IDS="${ALB_SUBNET_IDS:-${pub1},${pub2}}"
    DB_SUBNET_IDS="${DB_SUBNET_IDS:-${db1},${db2}}"
    DB_SUBNET_LIST="${DB_SUBNET_IDS//,/ }"
}

load_vpc_ids() {
    if [[ "$DRY_RUN" -eq 1 ]]; then
        VPC_ID="${VPC_ID:-vpc-dryrun}"
        EC2_SUBNET_IDS="${EC2_SUBNET_IDS:-subnet-pub-dryrun-a,subnet-pub-dryrun-b}"
        ALB_SUBNET_IDS="${ALB_SUBNET_IDS:-$EC2_SUBNET_IDS}"
        DB_SUBNET_IDS="${DB_SUBNET_IDS:-subnet-db-dryrun-a,subnet-db-dryrun-b}"
        DB_SUBNET_LIST="${DB_SUBNET_IDS//,/ }"
        return 0
    fi
    if [[ -z "$VPC_ID" ]]; then
        if [[ "$USE_DEFAULT_VPC" -eq 1 ]]; then
            VPC_ID="$(aws ec2 describe-vpcs --region "$REGION" \
                --filters "Name=isDefault,Values=true" --query "Vpcs[0].VpcId" --output text)"
            [[ -n "$VPC_ID" && "$VPC_ID" != "None" ]] || die "No default VPC found; omit --use-default-vpc or pass --vpc-id."
            warn "Using default VPC ($VPC_ID) per --use-default-vpc."
        else
            VPC_ID="$(aws ec2 describe-vpcs --region "$REGION" \
                --filters "Name=tag:Name,Values=$VPC_NAME" "Name=tag:ManagedBy,Values=$VPC_MANAGED_BY" "Name=state,Values=available" \
                --query "Vpcs[0].VpcId" --output text)"
            [[ -n "$VPC_ID" && "$VPC_ID" != "None" ]] || die "VPC '$VPC_NAME' not found. Run step 'vpc' first or pass --vpc-id / --use-default-vpc."
        fi
    fi
    VPC_CIDR="$(aws ec2 describe-vpcs --vpc-ids "$VPC_ID" --region "$REGION" \
        --query "Vpcs[0].CidrBlock" --output text)"
    aws ec2 modify-vpc-attribute --vpc-id "$VPC_ID" --region "$REGION" --enable-dns-support '{"Value":true}'
    aws ec2 modify-vpc-attribute --vpc-id "$VPC_ID" --region "$REGION" --enable-dns-hostnames '{"Value":true}'
    if [[ -z "$EC2_SUBNET_IDS" ]]; then
        EC2_SUBNET_IDS="$(aws ec2 describe-subnets --region "$REGION" \
            --filters "Name=vpc-id,Values=$VPC_ID" "Name=tag:Tier,Values=public" \
            --query "sort_by(Subnets,&AvailabilityZone)[].SubnetId" --output text | tr '\t' ',')"
    fi
    if [[ -z "$DB_SUBNET_IDS" ]]; then
        DB_SUBNET_IDS="$(aws ec2 describe-subnets --region "$REGION" \
            --filters "Name=vpc-id,Values=$VPC_ID" "Name=tag:Tier,Values=data" \
            --query "sort_by(Subnets,&AvailabilityZone)[].SubnetId" --output text | tr '\t' ',')"
        if [[ -z "$DB_SUBNET_IDS" || "$DB_SUBNET_IDS" == "None" ]]; then
            DB_SUBNET_IDS="$(aws ec2 describe-subnets --region "$REGION" \
                --filters "Name=vpc-id,Values=$VPC_ID" \
                --query "sort_by(Subnets,&AvailabilityZone)[].SubnetId" --output text | tr '\t' ',')"
        fi
    fi
    ALB_SUBNET_IDS="${ALB_SUBNET_IDS:-$EC2_SUBNET_IDS}"
    [[ "$EC2_SUBNET_IDS" == "None" ]] && EC2_SUBNET_IDS=""
    [[ "$ALB_SUBNET_IDS" == "None" ]] && ALB_SUBNET_IDS=""
    [[ -n "$DB_SUBNET_IDS" && "$DB_SUBNET_IDS" != "None" ]] || die "No subnets resolved for VPC $VPC_ID."
    DB_SUBNET_LIST="${DB_SUBNET_IDS//,/ }"
    if [[ -z "$IGW_ID" ]]; then
        IGW_ID="$(aws ec2 describe-internet-gateways --region "$REGION" \
            --filters "Name=attachment.vpc-id,Values=$VPC_ID" \
            --query "InternetGateways[0].InternetGatewayId" --output text)"
        [[ "$IGW_ID" == "None" ]] && IGW_ID=""
    fi
    if [[ -z "$PUB_RT_ID" ]]; then
        PUB_RT_ID="$(aws ec2 describe-route-tables --region "$REGION" \
            --filters "Name=vpc-id,Values=$VPC_ID" "Name=tag:Name,Values=${VPC_NAME}-pub-rt" \
            --query "RouteTables[0].RouteTableId" --output text)"
        [[ "$PUB_RT_ID" == "None" ]] && PUB_RT_ID=""
    fi
    if [[ -z "$DATA_RT_ID" ]]; then
        DATA_RT_ID="$(aws ec2 describe-route-tables --region "$REGION" \
            --filters "Name=vpc-id,Values=$VPC_ID" "Name=tag:Name,Values=${VPC_NAME}-data-rt" \
            --query "RouteTables[0].RouteTableId" --output text)"
        [[ "$DATA_RT_ID" == "None" ]] && DATA_RT_ID=""
    fi
    if [[ -z "$S3_VPCE_ID" ]]; then
        S3_VPCE_ID="$(aws ec2 describe-vpc-endpoints --region "$REGION" \
            --filters "Name=vpc-id,Values=$VPC_ID" "Name=service-name,Values=com.amazonaws.${REGION}.s3" "Name=vpc-endpoint-type,Values=Gateway" \
            --query "VpcEndpoints[0].VpcEndpointId" --output text)"
        [[ "$S3_VPCE_ID" == "None" ]] && S3_VPCE_ID=""
    fi
}

ensure_sg() {
    local sg_name="$1"
    local sg_desc="$2"
    local sg_id=""

    if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "sg-dryrun-${sg_name}"
        return 0
    fi

    sg_id="$(aws ec2 describe-security-groups \
        --region "$REGION" \
        --filters "Name=vpc-id,Values=$VPC_ID" "Name=group-name,Values=$sg_name" \
        --query "SecurityGroups[0].GroupId" \
        --output text)"

    if [[ -z "$sg_id" || "$sg_id" == "None" ]]; then
        sg_id="$(aws ec2 create-security-group \
            --region "$REGION" \
            --vpc-id "$VPC_ID" \
            --group-name "$sg_name" \
            --description "$sg_desc" \
            --tag-specifications "ResourceType=security-group,Tags=[{Key=Name,Value=$sg_name},{Key=Application,Value=$APP_NAME},{Key=Environment,Value=$ENV_NAME}]" \
            --query "GroupId" \
            --output text)"
        log "Created Security Group: $sg_name ($sg_id)" >&2
    else
        log "Reusing Security Group: $sg_name ($sg_id)" >&2
    fi
    echo "$sg_id"
}

# ------------------------------------------------------------------------------
# Module 1: IAM (EB EC2 role + EB service role)
# ------------------------------------------------------------------------------
step_iam() {
    log "1. Configuring Elastic Beanstalk IAM roles & instance profile..."

    python3 - <<'PY' > "$TMP_DIR/ec2-trust.json"
import json
print(json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "ec2.amazonaws.com"},
        "Action": "sts:AssumeRole"
    }]
}, indent=2))
PY

    python3 - <<'PY' > "$TMP_DIR/eb-service-trust.json"
import json
print(json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "elasticbeanstalk.amazonaws.com"},
        "Action": "sts:AssumeRole"
    }]
}, indent=2))
PY

    if [[ "$DRY_RUN" -eq 1 ]] || ! aws iam get-role --role-name "$EC2_ROLE_NAME" >/dev/null 2>&1; then
        run_aws iam create-role \
            --role-name "$EC2_ROLE_NAME" \
            --assume-role-policy-document "file://$TMP_DIR/ec2-trust.json" \
            --tags "Key=Application,Value=$APP_NAME" "Key=Environment,Value=$ENV_NAME" >>"$LOG_FILE"
        log "Created EC2 role: $EC2_ROLE_NAME"
    fi

    for arn in \
        "arn:aws:iam::aws:policy/AWSElasticBeanstalkWebTier" \
        "arn:aws:iam::aws:policy/AmazonSSMManagedEC2InstanceDefaultPolicy" \
        "arn:aws:iam::aws:policy/AmazonElasticFileSystemClientReadWriteAccess"; do
        run_aws iam attach-role-policy --role-name "$EC2_ROLE_NAME" --policy-arn "$arn" >>"$LOG_FILE"
    done

    if [[ "$DRY_RUN" -eq 1 ]] || ! aws iam get-instance-profile --instance-profile-name "$EC2_PROFILE_NAME" >/dev/null 2>&1; then
        run_aws iam create-instance-profile --instance-profile-name "$EC2_PROFILE_NAME" >>"$LOG_FILE"
        run_aws iam add-role-to-instance-profile \
            --instance-profile-name "$EC2_PROFILE_NAME" \
            --role-name "$EC2_ROLE_NAME" >>"$LOG_FILE"
        log "Created instance profile: $EC2_PROFILE_NAME"
    fi

    if [[ "$DRY_RUN" -eq 1 ]] || ! aws iam get-role --role-name "$EB_SERVICE_ROLE_NAME" >/dev/null 2>&1; then
        run_aws iam create-role \
            --role-name "$EB_SERVICE_ROLE_NAME" \
            --assume-role-policy-document "file://$TMP_DIR/eb-service-trust.json" \
            --tags "Key=Application,Value=$APP_NAME" "Key=Environment,Value=$ENV_NAME" >>"$LOG_FILE"
        log "Created EB service role: $EB_SERVICE_ROLE_NAME"
    fi

    for arn in \
        "arn:aws:iam::aws:policy/service-role/AWSElasticBeanstalkService" \
        "arn:aws:iam::aws:policy/service-role/AWSElasticBeanstalkEnhancedHealth" \
        "arn:aws:iam::aws:policy/AWSElasticBeanstalkManagedUpdatesCustomerRolePolicy"; do
        run_aws iam attach-role-policy --role-name "$EB_SERVICE_ROLE_NAME" --policy-arn "$arn" >>"$LOG_FILE"
    done
}

# ------------------------------------------------------------------------------
# Module 2: GitHub Actions OIDC Provider & Scoped Deploy Role (no static keys!)
# ------------------------------------------------------------------------------
step_oidc() {
    if [[ -z "$GITHUB_REPO" ]]; then
        warn "Skipping OIDC deploy role (--github-repo not provided). No static IAM keys were created."
        return 0
    fi
    [[ "$GITHUB_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "Invalid --github-repo: $GITHUB_REPO"

    log "2. Configuring GitHub Actions OIDC provider & scoped deploy role..."
    local oidc_arn=""
    if [[ "$DRY_RUN" -eq 0 ]]; then
        oidc_arn="$(aws iam list-open-id-connect-providers \
            --query "OpenIDConnectProviderList[?ends_with(Arn, 'oidc-provider/token.actions.githubusercontent.com')].Arn | [0]" \
            --output text)"
    fi

    if [[ -z "$oidc_arn" || "$oidc_arn" == "None" ]]; then
        oidc_arn="arn:aws:iam::${ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com"
        run_aws iam create-open-id-connect-provider \
            --url "https://token.actions.githubusercontent.com" \
            --client-id-list "sts.amazonaws.com" \
            --thumbprint-list "6938fd4d98bab03faadb97b34396831e3780aea1" >>"$LOG_FILE"
        log "Created GitHub OIDC provider: $oidc_arn"
    else
        log "Reusing GitHub OIDC provider: $oidc_arn"
    fi

    # Build strict sub claims (environment lock if --github-env set, plus branch ref)
    SUB_VALUE="repo:${GITHUB_REPO}:ref:refs/heads/${MOODLE_BRANCH}"
    if [[ -n "$GITHUB_ENV" ]]; then
        SUB_VALUE="repo:${GITHUB_REPO}:environment:${GITHUB_ENV}"
    fi

    OIDC_ARN="$oidc_arn" SUB_VALUE="$SUB_VALUE" python3 - <<'PY' > "$TMP_DIR/oidc-trust.json"
import json, os
print(json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Federated": os.environ["OIDC_ARN"]},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {
            "StringEquals": {
                "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                "token.actions.githubusercontent.com:sub": os.environ["SUB_VALUE"]
            }
        }
    }]
}, indent=2))
PY

    if [[ "$DRY_RUN" -eq 1 ]] || ! aws iam get-role --role-name "$OIDC_ROLE_NAME" >/dev/null 2>&1; then
        run_aws iam create-role \
            --role-name "$OIDC_ROLE_NAME" \
            --assume-role-policy-document "file://$TMP_DIR/oidc-trust.json" \
            --max-session-duration 3600 \
            --tags "Key=Application,Value=$APP_NAME" "Key=Environment,Value=$ENV_NAME" >>"$LOG_FILE"
        log "Created OIDC deploy role: $OIDC_ROLE_NAME (sub=$SUB_VALUE)"
    else
        run_aws iam update-assume-role-policy \
            --role-name "$OIDC_ROLE_NAME" \
            --policy-document "file://$TMP_DIR/oidc-trust.json" >>"$LOG_FILE"
        log "Updated OIDC trust policy on: $OIDC_ROLE_NAME (sub=$SUB_VALUE)"
    fi

    # Scoped permissions compatible with aws-actions/aws-elasticbeanstalk-deploy@v1.1.2
    REGION="$REGION" ACCOUNT_ID="$ACCOUNT_ID" APP_NAME="$APP_NAME" ENV_NAME="$ENV_NAME" EB_DEPLOY_BUCKET="$EB_DEPLOY_BUCKET" \
    python3 - <<'PY' > "$TMP_DIR/oidc-deploy-policy.json"
import json, os
r = os.environ["REGION"]
a = os.environ["ACCOUNT_ID"]
app = os.environ["APP_NAME"]
env = os.environ["ENV_NAME"]
bucket = os.environ["EB_DEPLOY_BUCKET"]
print(json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ElasticBeanstalkDeployScoped",
            "Effect": "Allow",
            "Action": [
                "elasticbeanstalk:CreateApplicationVersion",
                "elasticbeanstalk:UpdateEnvironment",
                "elasticbeanstalk:DescribeEnvironments",
                "elasticbeanstalk:DescribeEvents",
                "elasticbeanstalk:DescribeApplicationVersions",
                "elasticbeanstalk:DescribeConfigurationSettings",
                "elasticbeanstalk:RequestEnvironmentInfo",
                "elasticbeanstalk:RetrieveEnvironmentInfo"
            ],
            "Resource": [
                f"arn:aws:elasticbeanstalk:{r}:{a}:application/{app}",
                f"arn:aws:elasticbeanstalk:{r}:{a}:environment/{app}/{env}",
                f"arn:aws:elasticbeanstalk:{r}:{a}:applicationversion/{app}/*"
            ]
        },
        {
            "Sid": "ElasticBeanstalkBundleBucket",
            "Effect": "Allow",
            "Action": [
                "s3:GetObject",
                "s3:GetObjectVersion",
                "s3:PutObject",
                "s3:ListBucket",
                "s3:GetBucketLocation",
                "s3:GetBucketAcl",
                "s3:CreateBucket"
            ],
            "Resource": [
                f"arn:aws:s3:::{bucket}",
                f"arn:aws:s3:::{bucket}/*"
            ]
        },
        {
            "Sid": "EBReadOnlyLookups",
            "Effect": "Allow",
            "Action": [
                "elasticbeanstalk:CheckDNSAvailability",
                "elasticbeanstalk:ListPlatformVersions"
            ],
            "Resource": "*"
        }
    ]
}, indent=2))
PY

    run_aws iam put-role-policy \
        --role-name "$OIDC_ROLE_NAME" \
        --policy-name "EBDeployOIDCPolicy" \
        --policy-document "file://$TMP_DIR/oidc-deploy-policy.json" >>"$LOG_FILE"

    if [[ "$DRY_RUN" -eq 0 ]]; then
        OIDC_ROLE_ARN="$(aws iam get-role --role-name "$OIDC_ROLE_NAME" --query 'Role.Arn' --output text)"
        log "OIDC Role ARN: $OIDC_ROLE_ARN"
    else
        OIDC_ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${OIDC_ROLE_NAME}"
    fi
}

# ------------------------------------------------------------------------------
# Module 3: Dedicated Encrypted S3 Bucket (versioning + TLS-only + public block)
# ------------------------------------------------------------------------------
step_s3() {
    log "3. Provisioning hardened S3 bucket: $S3_BUCKET_NAME..."

    if [[ "$DRY_RUN" -eq 1 ]] || ! aws s3api head-bucket --bucket "$S3_BUCKET_NAME" >/dev/null 2>&1; then
        if [[ "$REGION" == "us-east-1" ]]; then
            run_aws s3api create-bucket --bucket "$S3_BUCKET_NAME" --region "$REGION" >>"$LOG_FILE"
        else
            run_aws s3api create-bucket \
                --bucket "$S3_BUCKET_NAME" \
                --region "$REGION" \
                --create-bucket-configuration "LocationConstraint=$REGION" >>"$LOG_FILE"
        fi
    fi

    run_aws s3api put-public-access-block \
        --bucket "$S3_BUCKET_NAME" \
        --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true" >>"$LOG_FILE"

    run_aws s3api put-bucket-versioning \
        --bucket "$S3_BUCKET_NAME" \
        --versioning-configuration "Status=Enabled" >>"$LOG_FILE"

    S3_BUCKET_NAME="$S3_BUCKET_NAME" KMS_KEY_ID="$KMS_KEY_ID" python3 - <<'PY' > "$TMP_DIR/s3-encryption.json"
import json, os
kms = os.environ.get("KMS_KEY_ID", "")
default_cfg = {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": kms} if kms else {"SSEAlgorithm": "aws:kms"}
print(json.dumps({
    "Rules": [{"ApplyServerSideEncryptionByDefault": default_cfg, "BucketKeyEnabled": True}]
}))
PY
    run_aws s3api put-bucket-encryption \
        --bucket "$S3_BUCKET_NAME" \
        --server-side-encryption-configuration "file://$TMP_DIR/s3-encryption.json" >>"$LOG_FILE"

    S3_BUCKET_NAME="$S3_BUCKET_NAME" python3 - <<'PY' > "$TMP_DIR/s3-tls-policy.json"
import json, os
b = os.environ["S3_BUCKET_NAME"]
print(json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "DenyInsecureTransport",
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{b}", f"arn:aws:s3:::{b}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}
    }]
}, indent=2))
PY
    run_aws s3api put-bucket-policy \
        --bucket "$S3_BUCKET_NAME" \
        --policy "file://$TMP_DIR/s3-tls-policy.json" >>"$LOG_FILE"

    S3_BUCKET_NAME="$S3_BUCKET_NAME" python3 - <<'PY' > "$TMP_DIR/ec2-s3-policy.json"
import json, os
b = os.environ["S3_BUCKET_NAME"]
print(json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": [f"arn:aws:s3:::{b}"]},
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"], "Resource": [f"arn:aws:s3:::{b}/*"]}
    ]
}, indent=2))
PY
    run_aws iam put-role-policy \
        --role-name "$EC2_ROLE_NAME" \
        --policy-name "MoodleS3AccessPolicy" \
        --policy-document "file://$TMP_DIR/ec2-s3-policy.json" >>"$LOG_FILE"
}

# ------------------------------------------------------------------------------
# Module 4: Dedicated Security Groups (no mutation of VPC default SG!)
# ------------------------------------------------------------------------------
step_security_groups() {
    [[ -n "$VPC_ID" ]] || load_vpc_ids
    log "4. Ensuring dedicated data-tier security groups in VPC $VPC_ID..."
    RDS_SG_ID="$(ensure_sg "moodle-${ENV_SLUG}-rds-sg" "Aurora MySQL SG for $ENV_NAME")"
    REDIS_SG_ID="$(ensure_sg "moodle-${ENV_SLUG}-redis-sg" "ElastiCache Redis SG for $ENV_NAME")"
    EFS_SG_ID="$(ensure_sg "moodle-${ENV_SLUG}-efs-sg" "EFS SG for $ENV_NAME")"
}

# ------------------------------------------------------------------------------
# Module 5: Encrypted EFS + Mount Targets
# ------------------------------------------------------------------------------
step_efs() {
    log "5. Provisioning encrypted EFS filesystem ($EFS_TOKEN)..."
    [[ -n "$VPC_ID" && -n "$DB_SUBNET_LIST" ]] || load_vpc_ids
    if [[ "$DRY_RUN" -eq 1 ]]; then
        EFS_ID="fs-dryrun"
        return 0
    fi

    EFS_ID="$(aws efs describe-file-systems \
        --region "$REGION" \
        --query "FileSystems[?CreationToken=='$EFS_TOKEN'].FileSystemId | [0]" \
        --output text)"

    if [[ -z "$EFS_ID" || "$EFS_ID" == "None" ]]; then
        local kms_args=()
        [[ -n "$KMS_KEY_ID" ]] && kms_args=(--kms-key-id "$KMS_KEY_ID")
        EFS_ID="$(aws efs create-file-system \
            --region "$REGION" \
            --creation-token "$EFS_TOKEN" \
            --encrypted \
            "${kms_args[@]}" \
            --tags "Key=Name,Value=moodle-${ENV_SLUG}-efs" "Key=Application,Value=$APP_NAME" "Key=Environment,Value=$ENV_NAME" \
            --query "FileSystemId" \
            --output text)"
        log "Created EFS: $EFS_ID"
    else
        log "Reusing EFS: $EFS_ID"
    fi

    # Wait until lifecycle state is available
    for _ in $(seq 1 30); do
        local state
        state="$(aws efs describe-file-systems --region "$REGION" --file-system-id "$EFS_ID" --query 'FileSystems[0].LifeCycleState' --output text)"
        [[ "$state" == "available" ]] && break
        sleep 5
    done

    [[ -n "$EFS_SG_ID" ]] || EFS_SG_ID="$(ensure_sg "moodle-${ENV_SLUG}-efs-sg" "EFS SG for $ENV_NAME")"

    # One mount target per unique AZ in DB_SUBNET_LIST
    local seen_azs=""
    for subnet in $DB_SUBNET_LIST; do
        local az
        az="$(aws ec2 describe-subnets --region "$REGION" --subnet-ids "$subnet" --query 'Subnets[0].AvailabilityZone' --output text)"
        [[ "$seen_azs" == *"|$az|"* ]] && continue
        seen_azs="${seen_azs}|${az}|"

        local existing_mt
        existing_mt="$(aws efs describe-mount-targets \
            --region "$REGION" \
            --file-system-id "$EFS_ID" \
            --query "MountTargets[?SubnetId=='$subnet'].MountTargetId | [0]" \
            --output text)"
        if [[ -z "$existing_mt" || "$existing_mt" == "None" ]]; then
            aws efs create-mount-target \
                --region "$REGION" \
                --file-system-id "$EFS_ID" \
                --subnet-id "$subnet" \
                --security-groups "$EFS_SG_ID" >>"$LOG_FILE"
            log "Created EFS mount target in $subnet ($az)"
        fi
    done
}

# ------------------------------------------------------------------------------
# Module 6: ElastiCache Redis (Multi-AZ, TLS + At-Rest Encryption + Auth Token)
# ------------------------------------------------------------------------------
step_redis() {
    log "6. Provisioning ElastiCache Redis HA replication group ($REDIS_ID)..."
    [[ -n "$VPC_ID" && -n "$DB_SUBNET_LIST" ]] || load_vpc_ids
    [[ -n "$REDIS_SG_ID" ]] || REDIS_SG_ID="$(ensure_sg "moodle-${ENV_SLUG}-redis-sg" "ElastiCache Redis SG for $ENV_NAME")"

    if [[ "$DRY_RUN" -eq 0 ]]; then
        if ! aws elasticache describe-cache-subnet-groups --region "$REGION" --cache-subnet-group-name "$REDIS_SUBNET_GROUP" >/dev/null 2>&1; then
            # shellcheck disable=SC2086
            aws elasticache create-cache-subnet-group \
                --region "$REGION" \
                --cache-subnet-group-name "$REDIS_SUBNET_GROUP" \
                --cache-subnet-group-description "Redis subnets for $ENV_NAME" \
                --subnet-ids $DB_SUBNET_LIST >>"$LOG_FILE"
        fi

        if ! aws elasticache describe-replication-groups --region "$REGION" --replication-group-id "$REDIS_ID" >/dev/null 2>&1; then
            local kms_args=()
            [[ -n "$KMS_KEY_ID" ]] && kms_args=(--kms-key-id "$KMS_KEY_ID")
            aws elasticache create-replication-group \
                --region "$REGION" \
                --replication-group-id "$REDIS_ID" \
                --replication-group-description "Moodle HA Redis ($ENV_NAME)" \
                --engine redis \
                --cache-node-type "$REDIS_NODE_TYPE" \
                --num-cache-clusters 2 \
                --automatic-failover-enabled \
                --multi-az-enabled \
                --transit-encryption-enabled \
                --at-rest-encryption-enabled \
                --auth-token "$REDIS_AUTH_TOKEN" \
                "${kms_args[@]}" \
                --security-group-ids "$REDIS_SG_ID" \
                --cache-subnet-group-name "$REDIS_SUBNET_GROUP" \
                --tags "Key=Application,Value=$APP_NAME" "Key=Environment,Value=$ENV_NAME" >>"$LOG_FILE"
            log "Initiated Redis replication group creation: $REDIS_ID"
        else
            log "Reusing Redis replication group: $REDIS_ID"
            if [[ "$NEW_REDIS_AUTH" -eq 1 && "$ROTATE_SECRETS" -eq 0 ]]; then
                warn "Redis already exists and REDIS_AUTH_TOKEN was not supplied. Pass existing REDIS_AUTH_TOKEN or --rotate-secrets before updating EB env vars."
                REDIS_AUTH_TOKEN=""
            fi
        fi

        aws application-autoscaling register-scalable-target \
            --region "$REGION" \
            --service-namespace elasticache \
            --resource-id "replication-group/$REDIS_ID" \
            --scalable-dimension "elasticache:replication-group:Replicas" \
            --min-capacity 1 \
            --max-capacity 3 >>"$LOG_FILE" || true

        log "Waiting for Redis ($REDIS_ID) to become available..."
        aws elasticache wait replication-group-available --region "$REGION" --replication-group-id "$REDIS_ID"

        REDIS_HOST="$(aws elasticache describe-replication-groups \
            --region "$REGION" \
            --replication-group-id "$REDIS_ID" \
            --query "ReplicationGroups[0].NodeGroups[0].PrimaryEndpoint.Address" \
            --output text)"
        log "Redis primary endpoint: $REDIS_HOST"
    else
        REDIS_HOST="dryrun.cache.amazonaws.com"
    fi
}

# ------------------------------------------------------------------------------
# Module 7: Aurora Serverless v2 (MySQL 8.4, KMS encrypted, TLS enforced, wait!)
# ------------------------------------------------------------------------------
step_aurora() {
    log "7. Provisioning Aurora Serverless v2 MySQL 8.4 ($DB_CLUSTER_ID)..."
    [[ -n "$VPC_ID" && -n "$DB_SUBNET_LIST" ]] || load_vpc_ids
    [[ -n "$RDS_SG_ID" ]] || RDS_SG_ID="$(ensure_sg "moodle-${ENV_SLUG}-rds-sg" "Aurora MySQL SG for $ENV_NAME")"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        DB_HOST="dryrun.cluster.ap-southeast-2.rds.amazonaws.com"
        return 0
    fi

    # Resolve latest standard Aurora MySQL 8.4.x patch dynamically if not pinned
    if [[ -z "$AURORA_ENGINE_VERSION" ]]; then
        AURORA_ENGINE_VERSION="$(aws rds describe-db-engine-versions \
            --region "$REGION" \
            --engine aurora-mysql \
            --output json | python3 - <<'PY'
import json, re, sys
versions = []
for v in json.load(sys.stdin).get("DBEngineVersions", []):
    ev = v.get("EngineVersion", "")
    m = re.match(r"^8\.4\.mysql_aurora\.8\.4\.(\d+)$", ev)
    if m and int(m.group(1)) < 900:
        versions.append((int(m.group(1)), ev))
if not versions:
    sys.exit("Could not find a standard Aurora MySQL 8.4.x engine version")
versions.sort()
print(versions[-1][1])
PY
)"
        log "Resolved latest Aurora MySQL 8.4 engine version: $AURORA_ENGINE_VERSION"
    fi

    if ! aws rds describe-db-subnet-groups --region "$REGION" --db-subnet-group-name "$DB_SUBNET_GROUP" >/dev/null 2>&1; then
        # shellcheck disable=SC2086
        aws rds create-db-subnet-group \
            --region "$REGION" \
            --db-subnet-group-name "$DB_SUBNET_GROUP" \
            --db-subnet-group-description "Aurora subnets for $ENV_NAME" \
            --subnet-ids $DB_SUBNET_LIST \
            --tags "Key=Application,Value=$APP_NAME" "Key=Environment,Value=$ENV_NAME" >>"$LOG_FILE"
    fi

    if ! aws rds describe-db-cluster-parameter-groups --region "$REGION" --db-cluster-parameter-group-name "$DB_PARAM_GROUP" >/dev/null 2>&1; then
        aws rds create-db-cluster-parameter-group \
            --region "$REGION" \
            --db-cluster-parameter-group-name "$DB_PARAM_GROUP" \
            --db-parameter-group-family aurora-mysql8.4 \
            --description "Moodle overrides for Aurora MySQL 8.4 ($ENV_NAME)" >>"$LOG_FILE"
    fi

    aws rds modify-db-cluster-parameter-group \
        --region "$REGION" \
        --db-cluster-parameter-group-name "$DB_PARAM_GROUP" \
        --parameters \
            "ParameterName=restrict_fk_on_non_standard_key,ParameterValue=OFF,ApplyMethod=immediate" \
            "ParameterName=require_secure_transport,ParameterValue=${DB_REQUIRE_TLS},ApplyMethod=immediate" >>"$LOG_FILE"
    log "Applied parameter group settings (require_secure_transport=$DB_REQUIRE_TLS)."

    if ! aws rds describe-db-clusters --region "$REGION" --db-cluster-identifier "$DB_CLUSTER_ID" >/dev/null 2>&1; then
        local kms_args=()
        [[ -n "$KMS_KEY_ID" ]] && kms_args=(--kms-key-id "$KMS_KEY_ID")
        aws rds create-db-cluster \
            --region "$REGION" \
            --db-cluster-identifier "$DB_CLUSTER_ID" \
            --engine aurora-mysql \
            --engine-version "$AURORA_ENGINE_VERSION" \
            --database-name "$DB_NAME" \
            --master-username "$DB_USERNAME" \
            --master-user-password "$DB_PASSWORD" \
            --db-subnet-group-name "$DB_SUBNET_GROUP" \
            --vpc-security-group-ids "$RDS_SG_ID" \
            --db-cluster-parameter-group-name "$DB_PARAM_GROUP" \
            --serverless-v2-scaling-configuration "MinCapacity=${AURORA_MIN_ACU},MaxCapacity=${AURORA_MAX_ACU}" \
            --storage-encrypted \
            "${kms_args[@]}" \
            --backup-retention-period "$BACKUP_RETENTION_DAYS" \
            --preferred-backup-window "14:00-14:30" \
            --preferred-maintenance-window "Sat:15:00-Sat:15:30" \
            --copy-tags-to-snapshot \
            "$DELETION_PROTECTION_FLAG" \
            --tags "Key=Application,Value=$APP_NAME" "Key=Environment,Value=$ENV_NAME" >>"$LOG_FILE"
        log "Initiated Aurora cluster creation: $DB_CLUSTER_ID"
    else
        log "Reusing Aurora cluster: $DB_CLUSTER_ID"
        if [[ "$NEW_DB_PASS" -eq 1 && "$ROTATE_SECRETS" -eq 0 ]]; then
            warn "Aurora cluster already exists and DB_PASSWORD was not supplied. Pass existing DB_PASSWORD or --rotate-secrets before updating EB env vars."
            DB_PASSWORD=""
        fi
    fi

    if ! aws rds describe-db-instances --region "$REGION" --db-instance-identifier "$DB_INSTANCE_ID" >/dev/null 2>&1; then
        aws rds create-db-instance \
            --region "$REGION" \
            --db-instance-identifier "$DB_INSTANCE_ID" \
            --db-cluster-identifier "$DB_CLUSTER_ID" \
            --engine aurora-mysql \
            --db-instance-class db.serverless \
            --no-publicly-accessible \
            --tags "Key=Application,Value=$APP_NAME" "Key=Environment,Value=$ENV_NAME" >>"$LOG_FILE"
        log "Initiated Aurora Serverless v2 instance creation: $DB_INSTANCE_ID"
    fi

    # Wait until both cluster and instance are fully ready before EB/verification
    log "Waiting for Aurora cluster ($DB_CLUSTER_ID) to become available..."
    aws rds wait db-cluster-available --region "$REGION" --db-cluster-identifier "$DB_CLUSTER_ID"
    log "Waiting for Aurora instance ($DB_INSTANCE_ID) to become available..."
    aws rds wait db-instance-available --region "$REGION" --db-instance-identifier "$DB_INSTANCE_ID"

    DB_HOST="$(aws rds describe-db-clusters \
        --region "$REGION" \
        --db-cluster-identifier "$DB_CLUSTER_ID" \
        --query "DBClusters[0].Endpoint" \
        --output text)"
    log "Aurora writer endpoint: $DB_HOST"
}

# ------------------------------------------------------------------------------
# Module 8: ACM Public Certificate (DNS validation)
# ------------------------------------------------------------------------------
step_acm() {
    log "8. Checking/requesting ACM certificate for $DOMAIN_NAME..."
    if [[ "$DRY_RUN" -eq 1 ]]; then
        CERT_ARN="arn:aws:acm:${REGION}:${ACCOUNT_ID}:certificate/dryrun"
        return 0
    fi

    CERT_ARN="$(aws acm list-certificates \
        --region "$REGION" \
        --query "CertificateSummaryList[?DomainName=='$DOMAIN_NAME'].CertificateArn | [0]" \
        --output text)"

    if [[ -z "$CERT_ARN" || "$CERT_ARN" == "None" ]]; then
        CERT_ARN="$(aws acm request-certificate \
            --region "$REGION" \
            --domain-name "$DOMAIN_NAME" \
            --validation-method DNS \
            --tags "Key=Application,Value=$APP_NAME" "Key=Environment,Value=$ENV_NAME" \
            --query "CertificateArn" \
            --output text)"
        log "Requested ACM cert: $CERT_ARN"
        warn "Add the DNS CNAME validation record in Cloudflare before ALB listener creation can finish."
    else
        log "Reusing ACM cert: $CERT_ARN"
    fi
}

# ------------------------------------------------------------------------------
# Module 9: Cloudflare Managed Prefix List (fails loudly on empty fetch!)
# ------------------------------------------------------------------------------
upsert_prefix_list() {
    local family="$1"
    local url="$2"
    local pl_name="$3"
    local max_entries="$4"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log "[DRY-RUN] Would fetch Cloudflare $family CIDRs from $url and sync prefix list $pl_name (max $max_entries)" >&2
        echo "pl-dryrun-${family}"
        return 0
    fi

    local cidrs_file="$TMP_DIR/cf-${family}.txt"
    curl -fsSL --max-time 15 "$url" | tr -d '\r' | grep -E '^[0-9a-fA-F.:]+/[0-9]+$' > "$cidrs_file" || true
    local count
    count="$(wc -l < "$cidrs_file" | tr -d '[:space:]')"
    [[ "$count" -ge 5 ]] || die "Cloudflare $family fetch returned only $count valid CIDRs from $url; aborting to avoid self-inflicted outage."


    local pl_id
    pl_id="$(aws ec2 describe-managed-prefix-lists \
        --region "$REGION" \
        --filters "Name=prefix-list-name,Values=$pl_name" \
        --query "PrefixLists[0].PrefixListId" \
        --output text)"

    local entries_json="$TMP_DIR/cf-${family}-entries.json"
    python3 - "$cidrs_file" "$pl_name" <<'PY' > "$entries_json"
import json, sys
with open(sys.argv[1]) as f:
    cidrs = [ln.strip() for ln in f if ln.strip()]
print(json.dumps([{"Cidr": c, "Description": "Cloudflare"} for c in cidrs]))
PY

    if [[ -z "$pl_id" || "$pl_id" == "None" ]]; then
        pl_id="$(aws ec2 create-managed-prefix-list \
            --region "$REGION" \
            --address-family "$family" \
            --prefix-list-name "$pl_name" \
            --max-entries "$max_entries" \
            --entries "file://$entries_json" \
            --tag-specifications "ResourceType=prefix-list,Tags=[{Key=Application,Value=$APP_NAME},{Key=Environment,Value=$ENV_NAME}]" \
            --query "PrefixList.PrefixListId" \
            --output text)"
        log "Created prefix list $pl_name ($pl_id) with $count CIDRs." >&2
    else
        local current_ver current_cidrs="$TMP_DIR/cf-${family}-current.txt"
        current_ver="$(aws ec2 describe-managed-prefix-lists \
            --region "$REGION" \
            --prefix-list-ids "$pl_id" \
            --query "PrefixLists[0].Version" \
            --output text)"
        aws ec2 get-managed-prefix-list-entries \
            --region "$REGION" \
            --prefix-list-id "$pl_id" \
            --query "Entries[*].Cidr" \
            --output text | tr '\t' '\n' | sort -u > "$current_cidrs"
        sort -u "$cidrs_file" > "$TMP_DIR/cf-${family}-new.txt"

        python3 - "$current_cidrs" "$TMP_DIR/cf-${family}-new.txt" "$TMP_DIR/cf-${family}-add.json" "$TMP_DIR/cf-${family}-rem.json" <<'PY'
import json, sys
old = set(ln.strip() for ln in open(sys.argv[1]) if ln.strip())
new = set(ln.strip() for ln in open(sys.argv[2]) if ln.strip())
adds = [{"Cidr": c, "Description": "Cloudflare"} for c in sorted(new - old)]
rems = [{"Cidr": c} for c in sorted(old - new)]
open(sys.argv[3], "w").write(json.dumps(adds))
open(sys.argv[4], "w").write(json.dumps(rems))
PY
        local add_len rem_len
        add_len="$(jq length "$TMP_DIR/cf-${family}-add.json")"
        rem_len="$(jq length "$TMP_DIR/cf-${family}-rem.json")"
        if [[ "$add_len" -gt 0 || "$rem_len" -gt 0 ]]; then
            local mod_args=(--region "$REGION" --prefix-list-id "$pl_id" --current-version "$current_ver")
            [[ "$add_len" -gt 0 ]] && mod_args+=(--add-entries "file://$TMP_DIR/cf-${family}-add.json")
            [[ "$rem_len" -gt 0 ]] && mod_args+=(--remove-entries "file://$TMP_DIR/cf-${family}-rem.json")
            aws ec2 modify-managed-prefix-list "${mod_args[@]}" >>"$LOG_FILE"
            log "Updated prefix list $pl_name ($pl_id): +$add_len / -$rem_len CIDRs." >&2
        else
            log "Prefix list $pl_name ($pl_id) already up to date ($count CIDRs)." >&2
        fi
    fi

    # Wait until prefix list finishes modifying
    for _ in $(seq 1 20); do
        local st
        st="$(aws ec2 describe-managed-prefix-lists --region "$REGION" --prefix-list-ids "$pl_id" --query 'PrefixLists[0].State' --output text)"
        [[ "$st" == "create-complete" || "$st" == "modify-complete" ]] && break
        sleep 3
    done
    echo "$pl_id"
}

step_cf_prefix() {
    if [[ "$ENABLE_CF_PREFIX_LIST" -ne 1 ]]; then
        log "9. Skipping Cloudflare prefix list (pass --enable-cf-prefix-list to enforce ALB SG CIDR lock)."
        return 0
    fi
    log "9. Syncing Cloudflare published IP prefix list(s)..."
    CF_PL_V4_ID="$(upsert_prefix_list "IPv4" "https://www.cloudflare.com/ips-v4" "$CF_PL_V4_NAME" 30)"
    if [[ "$ENABLE_IPV6_CF" -eq 1 ]]; then
        CF_PL_V6_ID="$(upsert_prefix_list "IPv6" "https://www.cloudflare.com/ips-v6" "$CF_PL_V6_NAME" 20)"
    fi
}

# ------------------------------------------------------------------------------
# Module 10: SES SMTP Credentials (checks 2-key IAM limit; safe Python env!)
# ------------------------------------------------------------------------------
step_ses() {
    if [[ "$SKIP_SES" -eq 1 ]]; then
        log "10. Skipping SES provisioning (--skip-ses)."
        return 0
    fi
    log "10. Provisioning SES SMTP identity & scoped IAM user ($SES_USER_NAME)..."
    run_aws ses verify-email-identity \
        --region "$REGION" \
        --email-address "no-reply@${DOMAIN_NAME}" >>"$LOG_FILE" || true

    if [[ "$DRY_RUN" -eq 1 ]] || ! aws iam get-user --user-name "$SES_USER_NAME" >/dev/null 2>&1; then
        run_aws iam create-user --user-name "$SES_USER_NAME" >>"$LOG_FILE"
    fi
    run_aws iam attach-user-policy \
        --user-name "$SES_USER_NAME" \
        --policy-arn "arn:aws:iam::aws:policy/AmazonSesSendingAccess" >>"$LOG_FILE"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        return 0
    fi

    local key_count
    key_count="$(aws iam list-access-keys --user-name "$SES_USER_NAME" --query 'length(AccessKeyMetadata)' --output text)"
    if [[ "$key_count" -ge 1 ]]; then
        warn "SES IAM user $SES_USER_NAME already has $key_count access key(s). Skipping creation to avoid IAM 2-key limit."
        return 0
    fi

    local creds_json="$TMP_DIR/ses-key.json"
    aws iam create-access-key --user-name "$SES_USER_NAME" --output json > "$creds_json"
    chmod 600 "$creds_json"

    local out_file="ses-smtp-${ENV_SLUG}.txt"
    ACCESS_KEY="$(jq -r '.AccessKey.AccessKeyId' "$creds_json")"
    SECRET_KEY="$(jq -r '.AccessKey.SecretAccessKey' "$creds_json")"
    SMTP_PASSWORD="$(REGION="$REGION" SECRET_KEY="$SECRET_KEY" python3 - <<'PY'
import base64, hashlib, hmac, os
def sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()
sig = sign(("AWS4" + os.environ["SECRET_KEY"]).encode("utf-8"), "11111111")
sig = sign(sig, os.environ["REGION"])
sig = sign(sig, "ses")
sig = sign(sig, "aws4_request")
sig = sign(sig, "SendRawEmail")
print(base64.b64encode(bytes([0x04]) + sig).decode("utf-8"))
PY
)"
    cat <<EOF > "$TMP_DIR/ses-smtp.txt"
SES SMTP Configuration for Moodle ($ENV_NAME)
=============================================
SMTP host:        email-smtp.${REGION}.amazonaws.com:465
SMTP security:    SSL
SMTP Auth Type:   LOGIN
SMTP username:    ${ACCESS_KEY}
SMTP password:    ${SMTP_PASSWORD}
No-reply address: no-reply@${DOMAIN_NAME}
EOF
    mv "$TMP_DIR/ses-smtp.txt" "$out_file"
    chmod 600 "$out_file"
    unset ACCESS_KEY SECRET_KEY SMTP_PASSWORD
    log "Saved SES SMTP credentials to $out_file (mode 600). Confirm verification email for no-reply@${DOMAIN_NAME}."
}

# ------------------------------------------------------------------------------
# Module 11: Elastic Beanstalk (AL2023 PHP 8.3, IMDSv2-only, JSON via python3)
# ------------------------------------------------------------------------------
step_eb() {
    log "11. Provisioning Elastic Beanstalk ($APP_NAME / $ENV_NAME)..."
    [[ -n "$VPC_ID" && ( "$USE_DEFAULT_VPC" -eq 1 || -n "$EC2_SUBNET_IDS" ) ]] || load_vpc_ids

    if [[ "$DRY_RUN" -eq 0 ]]; then
        aws elasticbeanstalk create-application \
            --region "$REGION" \
            --application-name "$APP_NAME" >>"$LOG_FILE" 2>&1 || true

        # Populate endpoints if earlier steps were skipped
        if [[ -z "$DB_HOST" ]]; then
            DB_HOST="$(aws rds describe-db-clusters --region "$REGION" --db-cluster-identifier "$DB_CLUSTER_ID" --query 'DBClusters[0].Endpoint' --output text 2>/dev/null || true)"
            [[ "$DB_HOST" == "None" ]] && DB_HOST=""
        fi
        if [[ -z "$REDIS_HOST" ]]; then
            REDIS_HOST="$(aws elasticache describe-replication-groups --region "$REGION" --replication-group-id "$REDIS_ID" --query 'ReplicationGroups[0].NodeGroups[0].PrimaryEndpoint.Address' --output text 2>/dev/null || true)"
            [[ "$REDIS_HOST" == "None" ]] && REDIS_HOST=""
        fi
        if [[ -z "$EFS_ID" ]]; then
            EFS_ID="$(aws efs describe-file-systems --region "$REGION" --query "FileSystems[?CreationToken=='$EFS_TOKEN'].FileSystemId | [0]" --output text 2>/dev/null || true)"
            [[ "$EFS_ID" == "None" ]] && EFS_ID=""
        fi
        if [[ -z "$CERT_ARN" ]]; then
            CERT_ARN="$(aws acm list-certificates --region "$REGION" --query "CertificateSummaryList[?DomainName=='$DOMAIN_NAME'].CertificateArn | [0]" --output text 2>/dev/null || true)"
            [[ "$CERT_ARN" == "None" ]] && CERT_ARN=""
        fi

        if [[ -z "$EB_STACK_NAME" ]]; then
            EB_STACK_NAME="$(aws elasticbeanstalk list-available-solution-stacks \
                --region "$REGION" \
                --output json | python3 - <<'PY'
import json, re, sys
stacks = []
for s in json.load(sys.stdin).get("SolutionStacks", []):
    if "64bit Amazon Linux 2023" in s and "running PHP 8.3" in s:
        m = re.search(r"v(\d+)\.(\d+)\.(\d+)", s)
        key = tuple(int(x) for x in m.groups()) if m else (0, 0, 0)
        stacks.append((key, s))
if not stacks:
    sys.exit("No AL2023 PHP 8.3 solution stack found")
stacks.sort()
print(stacks[-1][1])
PY
)"
            log "Resolved latest EB stack: $EB_STACK_NAME"
        fi
    else
        EB_STACK_NAME="${EB_STACK_NAME:-64bit Amazon Linux 2023 v4.x.x running PHP 8.3}"
    fi

    # Determine SSL mode string for Moodle config.php
    local moodle_ssl_mode="verify-full"
    [[ "$DB_REQUIRE_TLS" == "OFF" ]] && moodle_ssl_mode="require"

    # Build EB option settings JSON safely via python3 (zero injection risk)
    EB_SERVICE_ROLE_NAME="$EB_SERVICE_ROLE_NAME" \
    EC2_PROFILE_NAME="$EC2_PROFILE_NAME" \
    INSTANCE_TYPES="$INSTANCE_TYPES" \
    MIN_SIZE="$MIN_SIZE" \
    MAX_SIZE="$MAX_SIZE" \
    CERT_ARN="$CERT_ARN" \
    VPC_ID="$VPC_ID" \
    EC2_SUBNET_IDS="$EC2_SUBNET_IDS" \
    ALB_SUBNET_IDS="$ALB_SUBNET_IDS" \
    ASSOCIATE_PUBLIC_IP="$ASSOCIATE_PUBLIC_IP" \
    DB_HOST="$DB_HOST" \
    DB_NAME="$DB_NAME" \
    DB_USERNAME="$DB_USERNAME" \
    DB_PASSWORD="$DB_PASSWORD" \
    MOODLE_SSL_MODE="$moodle_ssl_mode" \
    WWWROOT="$WWWROOT" \
    REDIS_HOST="$REDIS_HOST" \
    REDIS_AUTH_TOKEN="$REDIS_AUTH_TOKEN" \
    EFS_ID="$EFS_ID" \
    python3 - <<'PY' > "$TMP_DIR/eb-options.json"
import json, os

def opt(ns, name, value):
    return {"Namespace": ns, "OptionName": name, "Value": str(value)}

opts = [
    opt("aws:elasticbeanstalk:environment", "LoadBalancerType", "application"),
    opt("aws:elasticbeanstalk:environment", "ServiceRole", os.environ["EB_SERVICE_ROLE_NAME"]),
    opt("aws:elasticbeanstalk:environment:proxy", "ProxyServer", "nginx"),
    opt("aws:autoscaling:launchconfiguration", "IamInstanceProfile", os.environ["EC2_PROFILE_NAME"]),
    opt("aws:autoscaling:launchconfiguration", "DisableIMDSv1", "true"),
    opt("aws:ec2:instances", "InstanceTypes", os.environ["INSTANCE_TYPES"]),
    opt("aws:autoscaling:asg", "MinSize", os.environ["MIN_SIZE"]),
    opt("aws:autoscaling:asg", "MaxSize", os.environ["MAX_SIZE"]),
    opt("aws:autoscaling:trigger", "MeasureName", "CPUUtilization"),
    opt("aws:autoscaling:trigger", "Statistic", "Average"),
    opt("aws:autoscaling:trigger", "Unit", "Percent"),
    opt("aws:autoscaling:trigger", "Period", "5"),
    opt("aws:autoscaling:trigger", "BreachDuration", "15"),
    opt("aws:autoscaling:trigger", "LowerThreshold", "30"),
    opt("aws:autoscaling:trigger", "UpperThreshold", "70"),
    opt("aws:elbv2:loadbalancer", "IdleTimeout", "300"),
    opt("aws:elbv2:listener:default", "ListenerEnabled", "false"),
    opt("aws:elasticbeanstalk:environment:process:default", "Port", "443"),
    opt("aws:elasticbeanstalk:environment:process:default", "Protocol", "HTTPS"),
    opt("aws:elasticbeanstalk:environment:process:default", "HealthCheckPath", "/login/index.php"),
    opt("aws:elasticbeanstalk:environment:process:default", "MatcherHTTPCode", "200,301,302,303"),
    opt("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled", "true"),
    opt("aws:elasticbeanstalk:managedactions", "PreferredStartTime", "Sat:16:00"),
    opt("aws:elasticbeanstalk:managedactions:platformupdate", "UpdateLevel", "minor"),
    opt("aws:elasticbeanstalk:managedactions:platformupdate", "InstanceRefreshEnabled", "true"),
    opt("aws:elasticbeanstalk:command", "DeploymentPolicy", "Rolling"),
    opt("aws:autoscaling:updatepolicy:rollingupdate", "RollingUpdateEnabled", "true"),
    opt("aws:autoscaling:updatepolicy:rollingupdate", "RollingUpdateType", "Health"),
    opt("aws:autoscaling:updatepolicy:rollingupdate", "MinInstancesInService", "1"),
    opt("aws:autoscaling:updatepolicy:rollingupdate", "MaxBatchSize", "1"),
]

if os.environ.get("CERT_ARN"):
    opts.extend([
        opt("aws:elbv2:listener:443", "ListenerEnabled", "true"),
        opt("aws:elbv2:listener:443", "Protocol", "HTTPS"),
        opt("aws:elbv2:listener:443", "SSLCertificateArns", os.environ["CERT_ARN"]),
    ])

if os.environ.get("EC2_SUBNET_IDS") and os.environ.get("VPC_ID"):
    opts.extend([
        opt("aws:ec2:vpc", "VPCId", os.environ["VPC_ID"]),
        opt("aws:ec2:vpc", "Subnets", os.environ["EC2_SUBNET_IDS"]),
        opt("aws:ec2:vpc", "AssociatePublicIpAddress", os.environ["ASSOCIATE_PUBLIC_IP"]),
    ])
if os.environ.get("ALB_SUBNET_IDS"):
    opts.extend([
        opt("aws:ec2:vpc", "ELBSubnets", os.environ["ALB_SUBNET_IDS"]),
        opt("aws:ec2:vpc", "ELBScheme", "public"),
    ])

env_vars = {
    "MOODLE_DB_HOST": os.environ["DB_HOST"],
    "MOODLE_DB_NAME": os.environ["DB_NAME"],
    "MOODLE_DB_USER": os.environ["DB_USERNAME"],
    "MOODLE_DB_PASS": os.environ["DB_PASSWORD"],
    "MOODLE_DB_SSL_MODE": os.environ["MOODLE_SSL_MODE"],
    "MOODLE_WWWROOT": os.environ["WWWROOT"],
    "MOODLE_REDIS_HOST": os.environ["REDIS_HOST"],
    "MOODLE_REDIS_AUTH": os.environ["REDIS_AUTH_TOKEN"],
    "MOODLE_EFS_ID": os.environ["EFS_ID"],
}
env_opts = [
    opt("aws:elasticbeanstalk:application:environment", k, v)
    for k, v in env_vars.items() if v != ""
]

print(json.dumps(opts + env_opts, indent=2))
PY
    chmod 600 "$TMP_DIR/eb-options.json"

    # Build minimal env-var-only update file
    python3 - "$TMP_DIR/eb-options.json" <<'PY' > "$TMP_DIR/eb-env-vars.json"
import json, sys
data = json.load(open(sys.argv[1]))
print(json.dumps([x for x in data if x["Namespace"] == "aws:elasticbeanstalk:application:environment"], indent=2))
PY
    chmod 600 "$TMP_DIR/eb-env-vars.json"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        log "[DRY-RUN] Would create/update EB environment $ENV_NAME on $EB_STACK_NAME"
        return 0
    fi

    local env_exists
    env_exists="$(aws elasticbeanstalk describe-environments \
        --region "$REGION" \
        --application-name "$APP_NAME" \
        --environment-names "$ENV_NAME" \
        --include-deleted false \
        --query "Environments[0].Status" \
        --output text)"

    if [[ -z "$env_exists" || "$env_exists" == "None" || "$env_exists" == "Terminated" ]]; then
        aws elasticbeanstalk create-environment \
            --region "$REGION" \
            --application-name "$APP_NAME" \
            --environment-name "$ENV_NAME" \
            --solution-stack-name "$EB_STACK_NAME" \
            --option-settings "file://$TMP_DIR/eb-options.json" >>"$LOG_FILE"
        log "Created EB environment: $ENV_NAME. Waiting for Ready status..."
    else
        aws elasticbeanstalk update-environment \
            --region "$REGION" \
            --application-name "$APP_NAME" \
            --environment-name "$ENV_NAME" \
            --option-settings "file://$TMP_DIR/eb-env-vars.json" >>"$LOG_FILE"
        log "Updated EB environment variables on: $ENV_NAME. Waiting for Ready status..."
    fi

    aws elasticbeanstalk wait environment-updated \
        --region "$REGION" \
        --application-name "$APP_NAME" \
        --environment-names "$ENV_NAME" || warn "EB wait timed out; check EB events/ACM DNS validation."
}

# ------------------------------------------------------------------------------
# Module 12: Strict Security Group Chaining (ALB -> EC2 -> RDS / Redis / EFS)
# ------------------------------------------------------------------------------
discover_eb_sgs() {
    EB_EC2_SG_ID="$(aws ec2 describe-security-groups \
        --region "$REGION" \
        --filters "Name=tag:elasticbeanstalk:environment-name,Values=$ENV_NAME" \
        --query "SecurityGroups[?contains(GroupName, 'AWSEBSecurityGroup') && !contains(GroupName, 'LoadBalancer')] | [0].GroupId" \
        --output text)"
    EB_ALB_SG_ID="$(aws ec2 describe-security-groups \
        --region "$REGION" \
        --filters "Name=tag:elasticbeanstalk:environment-name,Values=$ENV_NAME" \
        --query "SecurityGroups[?contains(GroupName, 'LoadBalancerSecurityGroup')] | [0].GroupId" \
        --output text)"
    [[ -n "$EB_EC2_SG_ID" && "$EB_EC2_SG_ID" != "None" ]] || die "Could not find EB EC2 security group for $ENV_NAME."
}

step_network_bind() {
    log "12. Enforcing strict security group chaining..."
    if [[ "$DRY_RUN" -eq 1 ]]; then
        return 0
    fi

    [[ -n "$VPC_ID" ]] || load_vpc_ids
    discover_eb_sgs
    [[ -n "$RDS_SG_ID" ]] || RDS_SG_ID="$(ensure_sg "moodle-${ENV_SLUG}-rds-sg" "Aurora MySQL SG for $ENV_NAME")"
    [[ -n "$REDIS_SG_ID" ]] || REDIS_SG_ID="$(ensure_sg "moodle-${ENV_SLUG}-redis-sg" "ElastiCache Redis SG for $ENV_NAME")"
    [[ -n "$EFS_SG_ID" ]] || EFS_SG_ID="$(ensure_sg "moodle-${ENV_SLUG}-efs-sg" "EFS SG for $ENV_NAME")"

    # EC2 port 443 strictly from ALB SG
    if [[ -n "$EB_ALB_SG_ID" && "$EB_ALB_SG_ID" != "None" ]]; then
        aws ec2 authorize-security-group-ingress \
            --region "$REGION" \
            --group-id "$EB_EC2_SG_ID" \
            --protocol tcp --port 443 \
            --source-group "$EB_ALB_SG_ID" 2>>"$LOG_FILE" || true
    fi

    # Ensure zero public ingress on EC2 SG (outbound-only public IPv4; SSM for shell)
    for pub_port in 22 80 443; do
        aws ec2 revoke-security-group-ingress --region "$REGION" --group-id "$EB_EC2_SG_ID" --protocol tcp --port "$pub_port" --cidr 0.0.0.0/0 2>>"$LOG_FILE" || true
        aws ec2 revoke-security-group-ingress --region "$REGION" --group-id "$EB_EC2_SG_ID" --protocol tcp --port "$pub_port" --cidr ::/0 2>>"$LOG_FILE" || true
    done

    # Data tier strictly from EB EC2 SG (no VPC-wide CIDRs!)
    aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$RDS_SG_ID" --protocol tcp --port 3306 --source-group "$EB_EC2_SG_ID" 2>>"$LOG_FILE" || true
    aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$REDIS_SG_ID" --protocol tcp --port 6379 --source-group "$EB_EC2_SG_ID" 2>>"$LOG_FILE" || true
    aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$EFS_SG_ID" --protocol tcp --port 2049 --source-group "$EB_EC2_SG_ID" 2>>"$LOG_FILE" || true

    # Bind dedicated SGs to Aurora & Redis
    aws rds modify-db-cluster \
        --region "$REGION" \
        --db-cluster-identifier "$DB_CLUSTER_ID" \
        --vpc-security-group-ids "$RDS_SG_ID" \
        --apply-immediately >>"$LOG_FILE"
    aws elasticache modify-replication-group \
        --region "$REGION" \
        --replication-group-id "$REDIS_ID" \
        --security-group-ids "$REDIS_SG_ID" \
        --apply-immediately >>"$LOG_FILE"

    # Optionally lock ALB SG port 443 strictly to Cloudflare prefix lists
    if [[ -n "$CF_PL_V4_ID" && -n "$EB_ALB_SG_ID" && "$EB_ALB_SG_ID" != "None" ]]; then
        aws ec2 authorize-security-group-ingress \
            --region "$REGION" \
            --group-id "$EB_ALB_SG_ID" \
            --ip-permissions "IpProtocol=tcp,FromPort=443,ToPort=443,PrefixListIds=[{PrefixListId=$CF_PL_V4_ID,Description=CloudflareIPv4}]" 2>>"$LOG_FILE" || true
        aws ec2 revoke-security-group-ingress \
            --region "$REGION" \
            --group-id "$EB_ALB_SG_ID" \
            --protocol tcp --port 443 --cidr 0.0.0.0/0 2>>"$LOG_FILE" || true
        log "Locked ALB SG ($EB_ALB_SG_ID) port 443 to Cloudflare IPv4 prefix list $CF_PL_V4_ID."
    fi
    if [[ -n "$CF_PL_V6_ID" && -n "$EB_ALB_SG_ID" && "$EB_ALB_SG_ID" != "None" ]]; then
        aws ec2 authorize-security-group-ingress \
            --region "$REGION" \
            --group-id "$EB_ALB_SG_ID" \
            --ip-permissions "IpProtocol=tcp,FromPort=443,ToPort=443,PrefixListIds=[{PrefixListId=$CF_PL_V6_ID,Description=CloudflareIPv6}]" 2>>"$LOG_FILE" || true
        aws ec2 revoke-security-group-ingress \
            --region "$REGION" \
            --group-id "$EB_ALB_SG_ID" \
            --protocol tcp --port 443 --cidr ::/0 2>>"$LOG_FILE" || true
        log "Locked ALB SG ($EB_ALB_SG_ID) port 443 to Cloudflare IPv6 prefix list $CF_PL_V6_ID."
    fi
}

# ------------------------------------------------------------------------------
# Module 13: Cloudflare Origin Lock (ALB mTLS Verify + Host/Header 403 Rule)
# ------------------------------------------------------------------------------
step_alb_lock() {
    log "13. Configuring ALB origin lock (mTLS / secret header / Host reject)..."
    if [[ "$DRY_RUN" -eq 1 ]]; then
        return 0
    fi

    ALB_ARN="$(aws elasticbeanstalk describe-environment-resources \
        --region "$REGION" \
        --environment-name "$ENV_NAME" \
        --query "EnvironmentResources.LoadBalancers[0].Name" \
        --output text)"
    [[ -n "$ALB_ARN" && "$ALB_ARN" != "None" ]] || die "Could not resolve ALB ARN for $ENV_NAME."

    ALB_DNS_NAME="$(aws elbv2 describe-load-balancers \
        --region "$REGION" \
        --load-balancer-arns "$ALB_ARN" \
        --query "LoadBalancers[0].DNSName" \
        --output text)"

    LISTENER_443_ARN="$(aws elbv2 describe-listeners \
        --region "$REGION" \
        --load-balancer-arn "$ALB_ARN" \
        --query "Listeners[?Port==\`443\`].ListenerArn | [0]" \
        --output text)"
    [[ -n "$LISTENER_443_ARN" && "$LISTENER_443_ARN" != "None" ]] || {
        warn "No port 443 listener found on $ALB_ARN yet (ACM cert may still be pending validation). Re-run with --only alb-lock after cert issuance."
        return 0
    }

    # 13a. Custom CA ALB mTLS (preferred, closes cross-tenant Cloudflare bypass)
    if [[ -n "$MTLS_CA_FILE" ]]; then
        local ca_key="mtls/${ENV_SLUG}/ca-bundle.pem"
        aws s3 cp "$MTLS_CA_FILE" "s3://${S3_BUCKET_NAME}/${ca_key}" --region "$REGION" --sse aws:kms >>"$LOG_FILE"

        TRUST_STORE_ARN="$(aws elbv2 describe-trust-stores \
            --region "$REGION" \
            --names "$TRUST_STORE_NAME" \
            --query "TrustStores[0].TrustStoreArn" \
            --output text 2>/dev/null || true)"

        if [[ -z "$TRUST_STORE_ARN" || "$TRUST_STORE_ARN" == "None" ]]; then
            TRUST_STORE_ARN="$(aws elbv2 create-trust-store \
                --region "$REGION" \
                --name "$TRUST_STORE_NAME" \
                --ca-certificates-bundle-s3-bucket "$S3_BUCKET_NAME" \
                --ca-certificates-bundle-s3-key "$ca_key" \
                --query "TrustStores[0].TrustStoreArn" \
                --output text)"
            log "Created ALB Trust Store: $TRUST_STORE_ARN"
        else
            aws elbv2 modify-trust-store \
                --region "$REGION" \
                --trust-store-arn "$TRUST_STORE_ARN" \
                --ca-certificates-bundle-s3-bucket "$S3_BUCKET_NAME" \
                --ca-certificates-bundle-s3-key "$ca_key" >>"$LOG_FILE"
            log "Updated ALB Trust Store CA bundle: $TRUST_STORE_ARN"
        fi

        aws elbv2 modify-listener \
            --region "$REGION" \
            --listener-arn "$LISTENER_443_ARN" \
            --mutual-authentication "Mode=verify,TrustStoreArn=${TRUST_STORE_ARN}" >>"$LOG_FILE"
        log "Enabled ALB mTLS (Mode=verify) on listener 443."
    fi

    if [[ -z "$MTLS_CA_FILE" && -z "$ORIGIN_HEADER_SECRETS" ]]; then
        warn "Neither --mtls-ca-file nor --origin-header-secrets was supplied. Host-header checks alone do NOT block Cloudflare bypass or CF-Connecting-IP spoofing."
    fi

    # 13b. Host header check (+ optional secret header stopgap) with default 403
    if [[ "$LOCK_HOST_HEADER" -eq 1 || -n "$ORIGIN_HEADER_SECRETS" ]]; then
        local default_tg_arn
        default_tg_arn="$(aws elbv2 describe-target-groups \
            --region "$REGION" \
            --load-balancer-arn "$ALB_ARN" \
            --query "TargetGroups[0].TargetGroupArn" \
            --output text)"
        [[ -n "$default_tg_arn" && "$default_tg_arn" != "None" ]] || die "No target group found for $ALB_ARN."

        # Build conditions JSON via python3
        DOMAIN_NAME="$DOMAIN_NAME" ORIGIN_HEADER_NAME="$ORIGIN_HEADER_NAME" ORIGIN_HEADER_SECRETS="$ORIGIN_HEADER_SECRETS" \
        python3 - <<'PY' > "$TMP_DIR/alb-conditions.json"
import json, os, sys
conditions = [{
    "Field": "host-header",
    "HostHeaderConfig": {"Values": [os.environ["DOMAIN_NAME"]]}
}]
raw_secrets = os.environ.get("ORIGIN_HEADER_SECRETS", "").strip()
if raw_secrets:
    vals = [s.strip() for s in raw_secrets.split(",") if s.strip()]
    if len(vals) > 3:
        sys.exit("ALB http-header conditions accept at most 3 values.")
    conditions.append({
        "Field": "http-header",
        "HttpHeaderConfig": {
            "HttpHeaderName": os.environ["ORIGIN_HEADER_NAME"],
            "Values": vals
        }
    })
print(json.dumps(conditions))
PY

        # Find or create priority-10 allow rule
        local rule_arn
        rule_arn="$(aws elbv2 describe-rules \
            --region "$REGION" \
            --listener-arn "$LISTENER_443_ARN" \
            --query "Rules[?Priority=='10'].RuleArn | [0]" \
            --output text)"

        if [[ -z "$rule_arn" || "$rule_arn" == "None" ]]; then
            aws elbv2 create-rule \
                --region "$REGION" \
                --listener-arn "$LISTENER_443_ARN" \
                --priority 10 \
                --conditions "file://$TMP_DIR/alb-conditions.json" \
                --actions "Type=forward,TargetGroupArn=${default_tg_arn}" >>"$LOG_FILE"
        else
            aws elbv2 modify-rule \
                --region "$REGION" \
                --rule-arn "$rule_arn" \
                --conditions "file://$TMP_DIR/alb-conditions.json" \
                --actions "Type=forward,TargetGroupArn=${default_tg_arn}" >>"$LOG_FILE"
        fi

        # Set default listener rule to fixed 403 reject
        aws elbv2 modify-listener \
            --region "$REGION" \
            --listener-arn "$LISTENER_443_ARN" \
            --default-actions "Type=fixed-response,FixedResponseConfig={StatusCode='403',ContentType='text/plain',MessageBody='Forbidden'}" >>"$LOG_FILE"
        log "Configured priority-10 origin allow rule and default 403 reject on port 443."
    fi
}

# ------------------------------------------------------------------------------
# Module 14: Optional SSM Parameter Store backup for secrets
# ------------------------------------------------------------------------------
step_ssm() {
    if [[ "$STORE_SSM" -ne 1 ]]; then
        return 0
    fi
    log "14. Storing environment secrets in SSM Parameter Store (SecureString)..."
    local kms_args=()
    [[ -n "$KMS_KEY_ID" ]] && kms_args=(--key-id "$KMS_KEY_ID")

    if [[ -n "$DB_PASSWORD" ]]; then
        run_aws ssm put-parameter --region "$REGION" --name "/moodle/${ENV_SLUG}/db-password" \
            --type SecureString --overwrite "${kms_args[@]}" --value "$DB_PASSWORD" >>"$LOG_FILE"
    fi
    if [[ -n "$REDIS_AUTH_TOKEN" ]]; then
        run_aws ssm put-parameter --region "$REGION" --name "/moodle/${ENV_SLUG}/redis-auth-token" \
            --type SecureString --overwrite "${kms_args[@]}" --value "$REDIS_AUTH_TOKEN" >>"$LOG_FILE"
    fi
}

# ------------------------------------------------------------------------------
# Module 15: Write non-secret state file for 03-verify-stack.sh
# ------------------------------------------------------------------------------
step_state() {
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"
    local state_json="${STATE_DIR}/${ENV_SLUG}.json"
    local reported_state="$STATE_FILE"

    case "$STATE_FORMAT" in
        env|json|both) ;;
        *) die "Invalid --state-format: $STATE_FORMAT (expected env, json, or both)." ;;
    esac

    if [[ "$STATE_FORMAT" == "env" || "$STATE_FORMAT" == "both" ]]; then
        cat <<EOF > "$TMP_DIR/state.env"
AWS_REGION="${REGION}"
APP_NAME="${APP_NAME}"
ENV_NAME="${ENV_NAME}"
ENV_SLUG="${ENV_SLUG}"
DOMAIN_NAME="${DOMAIN_NAME}"
WWWROOT="${WWWROOT}"
MOODLE_BRANCH="${MOODLE_BRANCH}"
VPC_ID="${VPC_ID}"
VPC_NAME="${VPC_NAME}"
VPC_CIDR="${VPC_CIDR}"
VPC_AZS="${VPC_AZS}"
IGW_ID="${IGW_ID}"
PUB_RT_ID="${PUB_RT_ID}"
DATA_RT_ID="${DATA_RT_ID}"
S3_VPCE_ID="${S3_VPCE_ID}"
EC2_SUBNET_IDS="${EC2_SUBNET_IDS}"
ALB_SUBNET_IDS="${ALB_SUBNET_IDS}"
DB_SUBNET_IDS="${DB_SUBNET_IDS}"
ASSOCIATE_PUBLIC_IP="${ASSOCIATE_PUBLIC_IP}"
S3_BUCKET_NAME="${S3_BUCKET_NAME}"
EFS_ID="${EFS_ID}"
DB_CLUSTER_ID="${DB_CLUSTER_ID}"
DB_INSTANCE_ID="${DB_INSTANCE_ID}"
DB_HOST="${DB_HOST}"
DB_NAME="${DB_NAME}"
DB_REQUIRE_TLS="${DB_REQUIRE_TLS}"
REDIS_ID="${REDIS_ID}"
REDIS_HOST="${REDIS_HOST}"
RDS_SG_ID="${RDS_SG_ID}"
REDIS_SG_ID="${REDIS_SG_ID}"
EFS_SG_ID="${EFS_SG_ID}"
EB_EC2_SG_ID="${EB_EC2_SG_ID}"
EB_ALB_SG_ID="${EB_ALB_SG_ID}"
ALB_ARN="${ALB_ARN}"
ALB_DNS_NAME="${ALB_DNS_NAME}"
LISTENER_443_ARN="${LISTENER_443_ARN}"
TRUST_STORE_ARN="${TRUST_STORE_ARN}"
CF_PL_V4_ID="${CF_PL_V4_ID}"
CF_PL_V6_ID="${CF_PL_V6_ID}"
OIDC_ROLE_ARN="${OIDC_ROLE_ARN}"
CERT_ARN="${CERT_ARN}"
EOF
        mv "$TMP_DIR/state.env" "$STATE_FILE"
        chmod 600 "$STATE_FILE"
        log "Saved non-secret infrastructure state to: $STATE_FILE"
    fi

    if [[ "$STATE_FORMAT" == "json" || "$STATE_FORMAT" == "both" ]]; then
        AWS_REGION="$REGION" APP_NAME="$APP_NAME" ENV_NAME="$ENV_NAME" ENV_SLUG="$ENV_SLUG" \
        DOMAIN_NAME="$DOMAIN_NAME" WWWROOT="$WWWROOT" MOODLE_BRANCH="$MOODLE_BRANCH" \
        S3_BUCKET_NAME="$S3_BUCKET_NAME" EFS_ID="$EFS_ID" DB_CLUSTER_ID="$DB_CLUSTER_ID" \
        DB_INSTANCE_ID="$DB_INSTANCE_ID" DB_HOST="$DB_HOST" DB_NAME="$DB_NAME" \
        DB_REQUIRE_TLS="$DB_REQUIRE_TLS" REDIS_ID="$REDIS_ID" REDIS_HOST="$REDIS_HOST" \
        RDS_SG_ID="$RDS_SG_ID" REDIS_SG_ID="$REDIS_SG_ID" EFS_SG_ID="$EFS_SG_ID" \
        EB_EC2_SG_ID="$EB_EC2_SG_ID" EB_ALB_SG_ID="$EB_ALB_SG_ID" ALB_ARN="$ALB_ARN" \
        ALB_DNS_NAME="$ALB_DNS_NAME" LISTENER_443_ARN="$LISTENER_443_ARN" \
        TRUST_STORE_ARN="$TRUST_STORE_ARN" CF_PL_V4_ID="$CF_PL_V4_ID" \
        CF_PL_V6_ID="$CF_PL_V6_ID" OIDC_ROLE_ARN="$OIDC_ROLE_ARN" CERT_ARN="$CERT_ARN" \
        python3 - <<'PY' > "$TMP_DIR/state.json"
import datetime, json, os
keys = [
    "AWS_REGION", "APP_NAME", "ENV_NAME", "ENV_SLUG", "DOMAIN_NAME", "WWWROOT",
    "MOODLE_BRANCH", "S3_BUCKET_NAME", "EFS_ID", "DB_CLUSTER_ID", "DB_INSTANCE_ID",
    "DB_HOST", "DB_NAME", "DB_REQUIRE_TLS", "REDIS_ID", "REDIS_HOST", "RDS_SG_ID",
    "REDIS_SG_ID", "EFS_SG_ID", "EB_EC2_SG_ID", "EB_ALB_SG_ID", "ALB_ARN",
    "ALB_DNS_NAME", "LISTENER_443_ARN", "TRUST_STORE_ARN", "CF_PL_V4_ID",
    "CF_PL_V6_ID", "OIDC_ROLE_ARN", "CERT_ARN",
]
payload = {
    "schema_version": 1,
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "state": {k: os.environ.get(k, "") for k in keys},
}
print(json.dumps(payload, indent=2))
PY
        mv "$TMP_DIR/state.json" "$state_json"
        chmod 600 "$state_json"
        log "Saved non-secret infrastructure state JSON to: $state_json"
        [[ "$STATE_FORMAT" == "json" ]] && reported_state="$state_json"
    fi
    STATE_FILE="$reported_state"

    echo ""
    echo "======================================================================"
    echo "Provisioning Summary ($ENV_NAME)"
    echo "======================================================================"
    echo "State file:          $STATE_FILE"
    echo "Domain / WWWROOT:    $DOMAIN_NAME -> $WWWROOT"
    echo "VPC / CIDR:          ${VPC_ID:-<unset>} (${VPC_CIDR:-<unset>}) | S3 VPCE: ${S3_VPCE_ID:-<unset>}"
    echo "Public/Data Subnets: ${EC2_SUBNET_IDS:-<unset>} | ${DB_SUBNET_IDS:-<unset>}"
    echo "EFS ID:              ${EFS_ID:-<unset>}"
    echo "Aurora Endpoint:     ${DB_HOST:-<unset>} (require_secure_transport=$DB_REQUIRE_TLS)"
    echo "Redis Endpoint:      ${REDIS_HOST:-<unset>}"
    echo "ALB DNS:             ${ALB_DNS_NAME:-<pending ACM/listener>}"
    echo "GitHub Vars to set:  AWS_REGION=$REGION"
    echo "                     EB_APP_NAME=$APP_NAME"
    echo "                     EB_ENV_NAME=$ENV_NAME"
    echo "                     TARGET_BRANCH=$MOODLE_BRANCH"
    [[ -n "$OIDC_ROLE_ARN" ]] && echo "                     AWS_DEPLOY_ROLE_ARN=$OIDC_ROLE_ARN"
    echo "Next steps:          1) Run 02-generate-app-bundle.sh to generate repo files."
    echo "                     2) Validate ACM DNS CNAME in Cloudflare (if pending)."
    echo "                     3) Deploy via GitHub Actions OIDC, then run 03-verify-stack.sh --state $STATE_FILE --run-ssm"
    echo "======================================================================"
}

# ------------------------------------------------------------------------------
# Execute
# ------------------------------------------------------------------------------
should_run "vpc"             && step_vpc
should_run "iam"             && step_iam
should_run "oidc"            && step_oidc
should_run "s3"              && step_s3
should_run "security-groups" && step_security_groups
should_run "efs"             && step_efs
should_run "redis"           && step_redis
should_run "aurora"          && step_aurora
should_run "acm"             && step_acm
should_run "cf-prefix"       && step_cf_prefix
should_run "ses"             && step_ses
should_run "eb"              && step_eb
should_run "network-bind"    && step_network_bind
should_run "alb-lock"        && step_alb_lock
should_run "ssm"             && step_ssm
should_run "state"           && step_state
