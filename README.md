# Moodle 5.2 AWS Rebuild & Verification Scripts

This repository toolkit replaces the legacy monolithic provisioning script with three single-purpose, idempotent Bash scripts designed for **security, stability, and repeatable disaster recovery** on AWS Elastic Beanstalk (Amazon Linux 2023 / PHP 8.3), Aurora Serverless v2 (MySQL 8.4), ElastiCache Redis (Multi-AZ TLS), EFS, S3, ACM, and Cloudflare.

| Script | Purpose | Mutates AWS? |
|---|---|---|
| `01-provision-infra.sh` | Provisions and hardens AWS infrastructure, GitHub Actions OIDC, Cloudflare prefix lists, and ALB origin locking. Writes non-secret state to `.rebuild-state/<env-slug>.env` and `.json` (controlled by `--state-format`). | Yes (unless `--dry-run`) |
| `02-generate-app-bundle.sh` | Generates the environment-agnostic Moodle EB/Nginx/PHP/hook/`config.php`/GitHub Actions files (`27` files) ready to commit to Git. | No |
| `03-verify-stack.sh` | Runs read-only AWS posture audits, external perimeter/bypass probes, and optional in-instance SSM checks (replacing web-exposed `sys-test.php`). | No |

---

## Prerequisites

Install these tools on your workstation (or jump host) before running the scripts:

* **AWS CLI v2** configured with credentials capable of managing IAM, VPC/EC2, S3, EFS, RDS, ElastiCache, ACM, Elastic Beanstalk, ELBv2, SES, and SSM.
* **`bash`**, **`jq`**, **`python3`**, **`curl`**, and **`openssl`**.
* *(Optional for local linting)* `shellcheck`, `php` 8.3, and `yamllint`.

Make the scripts executable:

```bash
chmod +x 01-provision-infra.sh 02-generate-app-bundle.sh 03-verify-stack.sh
```

---

## End-to-End Workflow (Staging First)

All scripts default safely to `MaruMoodle-Staging` in `ap-southeast-2` and refuse to touch any environment matching `*prod*` unless `--allow-prod` is passed.

### 1. Dry-run `01-provision-infra.sh`

Verify your local toolchain and inspect the planned actions without creating AWS resources:

```bash
./01-provision-infra.sh \
  --dry-run \
  --enable-cf-prefix-list \
  --github-repo <owner/repo> \
  --github-env staging
```

### 2. Provision AWS Infrastructure

All `--vpc-id` and `--*-subnet-ids` flags are **optional** (and only exist on `01-provision-infra.sh`; `02-generate-app-bundle.sh` and `03-verify-stack.sh` do not take VPC or subnet flags). If omitted, `01-provision-infra.sh` falls back to the account's default VPC and discovers subnets from it. Pass `--vpc-id` (and optionally dedicated subnet overrides) only when you want to target a specific VPC or isolate tiers across subnets, along with your custom CA PEM for Cloudflare Authenticated Origin Pulls (`--mtls-ca-file`):

```bash
./01-provision-infra.sh \
  --env MaruMoodle-Staging \
  --domain staging.learn.maruacademy.com.au \
  --github-repo <owner/repo> \
  --github-env staging \
  --vpc-id vpc-xxxxxxxx \
  --enable-cf-prefix-list \
  --mtls-ca-file ./cf-aop-ca.pem \
  --store-ssm
```

### Creating the Custom CA PEM (`cf-aop-ca.pem`) for ALB mTLS

AWS ALB `Mode=verify` trust stores require an X.509v3 PEM CA bundle (no blank lines, and any `#` comments cannot contain `-`) [cite: 1.2.1], while Cloudflare Authenticated Origin Pulls (zone-level or per-hostname) expects a leaf certificate signed by that CA [cite: 1.1.1, 1.1.2].

1. Create a working directory with restrictive permissions:
   ```bash
   mkdir -p ./cf-aop && chmod 700 ./cf-aop && cd ./cf-aop
   ```
2. Generate the custom CA key and root CA certificate (`cf-aop-ca.pem` is the file you pass to `--mtls-ca-file`):
   ```bash
   openssl genrsa -out ca.key 4096
   openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
     -subj "/CN=MaruMoodle-Origin-CA/O=Maru Academy" \
     -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
     -addext "keyUsage=critical,keyCertSign,cRLSign" \
     -out cf-aop-ca.pem
   chmod 600 ca.key
   ```
3. Generate the Cloudflare client leaf key, CSR, and signed certificate (`client.crt`):
   ```bash
   cat <<'EOF' > client.ext
   extendedKeyUsage = clientAuth
   keyUsage = digitalSignature
   EOF
   openssl req -newkey rsa:2048 -nodes -keyout client.key \
     -subj "/CN=staging.learn.maruacademy.com.au" \
     -out client.csr
   openssl x509 -req -in client.csr -CA cf-aop-ca.pem -CAkey ca.key -CAcreateserial \
     -out client.crt -days 825 -sha256 -extfile client.ext
   ```
4. Verify the chain and confirm `cf-aop-ca.pem` has no blank lines before uploading:
   ```bash
   openssl verify -CAfile cf-aop-ca.pem client.crt
   grep -n '^$' cf-aop-ca.pem && echo "ERROR: blank line in CA PEM" || echo "OK: no blank lines"
   ```
5. Upload `client.crt` and `client.key` to Cloudflare (**SSL/TLS → Origin Server → Authenticated Origin Pulls**, zone-level or per-hostname) and enable AOP [cite: 1.1.1, 1.1.2]. Keep `ca.key` and `client.key` out of Git (`.gitignore` / `zip -x` already excludes `*.pem` and `*.key`).

> **Note on ACM DNS validation:** On a fresh domain, `01-provision-infra.sh` requests an ACM certificate and warns you to add the validation CNAME in Cloudflare. Once the certificate status becomes `ISSUED`, re-run only the ALB lock step:
> ```bash
> ./01-provision-infra.sh --env MaruMoodle-Staging --mtls-ca-file ./cf-aop-ca.pem --only alb-lock
> ```

> **Stopgap origin lock:** If you are not yet ready for custom-CA mTLS, use `--origin-header-secrets <random-secret>` (accepts up to 3 comma-separated values for zero-downtime rotation) instead of `--mtls-ca-file`.

At completion, the script saves non-secret resource IDs to `.rebuild-state/<env-slug>.env` and `.rebuild-state/<env-slug>.json` (mode `0600`, controlled by `--state-format env|json|both`) and prints the exact GitHub Actions repository variables to configure.

### 3. Generate the Application Repo Bundle

Generate the clean, secret-free repository files:

```bash
./02-generate-app-bundle.sh --out ./app-bundle --branch MOODLE_502_STABLE
```

*(Pass `--force` to overwrite an existing non-empty output directory.)*

1. Lint locally (optional):
   ```bash
   shellcheck ./app-bundle/.platform/hooks/*/*.sh
   php -l ./app-bundle/config.php
   ```
2. Copy the contents of `./app-bundle/` into your Moodle repository root, commit, and push to `MOODLE_502_STABLE`.
3. Remove any legacy `sys-test.php` from the repo root or `public/` (the CI workflow and predeploy hook will block/delete it automatically).
4. In GitHub (**Settings → Secrets and variables → Actions → Variables**), set the variables printed by `01-provision-infra.sh`:
   * `AWS_REGION`
   * `AWS_DEPLOY_ROLE_ARN`
   * `EB_APP_NAME`
   * `EB_ENV_NAME`
   * `TARGET_BRANCH` (e.g., `MOODLE_502_STABLE`)
   * `GITHUB_ENVIRONMENT` (e.g., `staging` or `production`)
5. Trigger the **Deploy Moodle to AWS** workflow manually via `workflow_dispatch`.

### 4. Verify the Stack (Read-Only + SSM)

Run the full posture audit, external origin-bypass probes, and in-instance SSM checks (replacing `sys-test.php`):

```bash
./03-verify-stack.sh --state .rebuild-state/marumoodle-staging.env --run-ssm
```

Add `--strict` if you want warnings (`WARN`) to also return a non-zero exit code.

---

## Script Reference

### `01-provision-infra.sh`

| Flag | Description |
|---|---|
| `--env NAME` | Elastic Beanstalk environment name (default: `MaruMoodle-Staging`). |
| `--app NAME` | Elastic Beanstalk application name (default: `MaruMoodleLMS`). |
| `--region REGION` | AWS region (default: `ap-southeast-2`). |
| `--domain FQDN` | Public domain name (default: `staging.learn.maruacademy.com.au`). |
| `--wwwroot URL` | Moodle `https://` URL (defaults to `https://<domain>`). |
| `--branch BRANCH` | Git branch for OIDC trust policy (default: `MOODLE_502_STABLE`). |
| `--github-repo OWNER/REPO` | Enables GitHub Actions OIDC provider and scoped deploy role. |
| `--github-env NAME` | Locks the OIDC `sub` claim to a GitHub Environment. |
| `--vpc-id VPC_ID` | Optional target VPC ID (defaults to the account default VPC with a warning). |
| `--ec2-subnet-ids ID1,ID2` | Optional EC2 subnet override within `--vpc-id` (private recommended). |
| `--db-subnet-ids ID1,ID2` | Optional Aurora/Redis/EFS subnet override (defaults to all subnets in `--vpc-id`). |
| `--alb-subnet-ids ID1,ID2` | Optional public ALB subnet override within `--vpc-id`. |
| `--kms-key-id ARN_OR_ID` | Optional customer-managed KMS key for S3, EFS, Aurora, Redis, and SSM. |
| `--mtls-ca-file PATH` | Uploads custom CA PEM to S3 and enables ALB mTLS (`Mode=verify`). |
| `--origin-header-secrets S1,S2` | Up to 3 comma-separated secret values for ALB header validation. |
| `--origin-header-name NAME` | Header name for secret validation (default: `X-Origin-Verify`). |
| `--enable-cf-prefix-list` | Fetches Cloudflare IPv4 CIDRs and restricts ALB SG port `443`. |
| `--enable-ipv6-cf` | Also manages Cloudflare IPv6 prefix list. |
| `--no-lock-host-header` | Disables default ALB `Host` header check + `403` reject. |
| `--db-require-tls ON\|OFF` | Sets Aurora `require_secure_transport` (default: `ON`). |
| `--aurora-version VER` | Pins Aurora MySQL `8.4.x` version (auto-resolves latest if omitted). |
| `--eb-stack NAME` | Pins EB AL2023 PHP 8.3 stack (auto-resolves latest if omitted). |
| `--min-instances N` / `--max-instances N` | ASG bounds (default min: `1` for staging/dev, `2` otherwise; max: `10`). |
| `--backup-retention DAYS` | Aurora automated backup retention (`1`–`35`, default: `7`). |
| `--store-ssm` | Stores DB/Redis secrets in SSM Parameter Store (`SecureString`). |
| `--rotate-secrets` | Generates new DB/Redis passwords even when resources already exist. |
| `--skip-ses` | Skips SES identity and SMTP IAM user creation. |
| `--only s1,s2` / `--skip s1,s2` | Run or skip specific steps (`iam,oidc,s3,security-groups,efs,redis,aurora,acm,cf-prefix,ses,eb,network-bind,alb-lock,ssm,state`). |
| `--config FILE` | Sources variable overrides from a file. |
| `--allow-prod` | Required safety gate when `--env` contains `prod`. |
| `--state-format FMT` | State output format: `env`, `json`, or `both` (default: `both`). |
| `--dry-run` | Prints planned actions without mutating AWS. |

### `02-generate-app-bundle.sh`

| Flag | Description |
|---|---|
| `--out DIR` | Output directory for generated repo files (default: `./app-bundle`). |
| `--branch BRANCH` | Default target branch printed in setup instructions (default: `MOODLE_502_STABLE`). |
| `--force` | Overwrites existing files inside `--out`. *(No VPC/subnet flags.)* |

### `03-verify-stack.sh`

| Flag | Description |
|---|---|
| `--state FILE` | Loads resource IDs from `.rebuild-state/<env-slug>.env` or `.rebuild-state/<env-slug>.json` (parsed safely via `python3`, no `eval`). |
| `--region`, `--env`, `--domain`, `--db-cluster`, `--redis-id`, `--efs-id`, `--bucket`, `--alb-dns` | Manual overrides when not using `--state`. |
| `--origin-header-name` / `--origin-header-secret` | Tests the valid secret-header allow path against the ALB. |
| `--run-ssm` | Executes read-only checks on 1 EC2 node via SSM (`00-real-ip.conf`, CA bundles, `sys-test.php` absence, EFS write+`flock` as `webapp`, Redis verified TLS+AUTH+PING, Aurora `Ssl_cipher`, plaintext DB refusal). |
| `--strict` | Exits non-zero on `WARN` in addition to `FAIL`. *(No VPC/subnet flags; reads VPC/state from `--state`.)* |

---

## Production Rebuild / Cutover

Only after staging deploys cleanly and passes `03-verify-stack.sh --run-ssm`:

```bash
./01-provision-infra.sh \
  --env MaruMoodle-Prod-v2 \
  --domain learn.maruacademy.com.au \
  --github-repo <owner/repo> \
  --github-env production \
  --enable-cf-prefix-list \
  --mtls-ca-file ./cf-aop-ca.pem \
  --store-ssm \
  --allow-prod
```

Then run verification against production state:

```bash
./03-verify-stack.sh --state .rebuild-state/marumoodle-prod-v2.env --run-ssm
```

---

## Operational Notes

* **Private subnets without NAT:** `.ebextensions/03-rds-ca-bundle.config` downloads `global-bundle.pem` over HTTPS at boot. If EC2 subnets have no outbound egress, commit `global-bundle.pem` into the repository and copy it locally instead.
* **No secrets in logs or Git:** Never commit `.rebuild-state/*.env`, `.rebuild-state/*.json`, `moodle_infra_provision.log`, `ses-smtp-*.txt`, or `ca.key`/`client.key` (and ensure `cf-aop-ca.pem` stays outside the repo root if you do not want it bundled in deploys).
* **Aurora SSL mode:** `01-provision-infra.sh` defaults `MOODLE_DB_SSL_MODE` to `verify-full` when `--db-require-tls ON`. Confirm compatibility in staging with `03-verify-stack.sh --run-ssm` before cutting over production.
