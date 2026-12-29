# Moodle 5.2 AWS Rebuild & Verification Scripts

This repository toolkit replaces the legacy monolithic provisioning script with three single-purpose, idempotent Bash scripts designed for **security, stability, and repeatable disaster recovery** on AWS Elastic Beanstalk (Amazon Linux 2023 / PHP 8.3), Aurora Serverless v2 (MySQL 8.4), ElastiCache Redis (Multi-AZ TLS), EFS, S3, ACM, and Cloudflare.

| Script | Purpose | Mutates AWS? |
|---|---|---|
| `01-provision-infra.sh` | Provisions and hardens a least-cost custom VPC (or reuses an existing VPC), AWS infrastructure, GitHub Actions OIDC, Cloudflare prefix lists, and ALB origin locking. Writes non-secret state to `.rebuild-state/<env-slug>.env`. | Yes (unless `--dry-run`) |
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

By default, step `vpc` creates an idempotent, least-cost custom VPC (`10.42.0.0/16` non-prod, `10.43.0.0/16` prod) with 2 public subnets (ALB + outbound-only EB EC2 with zero public ingress), 2 isolated data subnets (Aurora/Redis/EFS, no `0.0.0.0/0` route), an Internet Gateway, and a free S3 Gateway VPC endpoint—no NAT Gateway or paid Interface endpoints required. No `--vpc-id` or subnet flags are needed; pass your custom CA PEM for Cloudflare Authenticated Origin Pulls (`--mtls-ca-file`):

```bash
./01-provision-infra.sh \
  --env MaruMoodle-Staging \
  --domain staging.learn.maruacademy.com.au \
  --github-repo <owner/repo> \
  --github-env staging \
  --enable-cf-prefix-list \
  --mtls-ca-file ./cf-aop-ca.pem \
  --store-ssm
```

> **Existing VPC / private EC2 override:** To reuse an existing VPC instead of creating one, pass `--vpc-id <vpc-id>` along with `--ec2-subnet-ids`, `--db-subnet-ids`, and `--alb-subnet-ids` (add `--associate-public-ip false` only if EC2 subnets are private with a NAT Gateway). Pass `--use-default-vpc` only for the legacy default-VPC fallback.

### Creating the Custom CA PEM (`cf-aop-ca.pem`) for ALB mTLS

AWS ALB `Mode=verify` trust stores require an X.509v3 PEM CA bundle (no blank lines, and any `#` comments cannot contain `-`), while Cloudflare Authenticated Origin Pulls (zone-level or per-hostname) expects a leaf certificate signed by that CA.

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
5. Upload `client.crt` and `client.key` to Cloudflare (**SSL/TLS → Origin Server → Authenticated Origin Pulls**, zone-level or per-hostname) and enable AOP. Keep `ca.key` and `client.key` out of Git (`.gitignore` / `zip -x` already excludes `*.pem` and `*.key`).

> **Note on ACM DNS validation:** On a fresh domain, `01-provision-infra.sh` requests an ACM certificate and warns you to add the validation CNAME in Cloudflare. Once the certificate status becomes `ISSUED`, re-run only the ALB lock step:
> ```bash
> ./01-provision-infra.sh \
>   --env MaruMoodle-Staging \
>   --mtls-ca-file ./cf-aop-ca.pem \
>   --only alb-lock
> ```
>
> **Stopgap origin lock:** If you are not yet ready for custom-CA mTLS, use `--origin-header-secrets <random-secret>` (accepts up to 3 comma-separated values for zero-downtime rotation) instead of `--mtls-ca-file`.

At completion, the script saves non-secret resource IDs to `.rebuild-state/<env-slug>.env` (mode `0600`) and prints the exact GitHub Actions repository variables to configure.

### 3. Generate the Application Repo Bundle

Generate the clean, secret-free repository files:

```bash
./02-generate-app-bundle.sh \
    --out ./app-bundle \
    --branch MOODLE_502_STABLE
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
./03-verify-stack.sh \
    --state .rebuild-state/marumoodle-staging.env \
    --run-ssm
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
| `--vpc-id VPC_ID` | Reuses an existing VPC instead of creating a custom VPC. |
| `--vpc-name NAME` | `Name` tag used to look up/create the managed custom VPC (default: `moodle-<env-slug>-vpc`). |
| `--vpc-cidr CIDR` | IPv4 CIDR (`/22` or larger) for the created VPC (default: `10.42.0.0/16` non-prod, `10.43.0.0/16` prod). |
| `--use-default-vpc` | Legacy fallback to the account default VPC instead of creating a custom VPC. |
| `--ec2-subnet-ids` / `--alb-subnet-ids` | Overrides EB EC2 and ALB subnets (defaults to created public subnets). |
| `--db-subnet-ids` | Overrides Aurora, ElastiCache Redis, and EFS subnets (defaults to created isolated data subnets). |
| `--associate-public-ip BOOL` | Assigns public IPv4 to EB EC2 instances: `true`\|`false` (default: `true`). |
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
| `--only s1,s2` / `--skip s1,s2` | Run or skip specific steps (`vpc,iam,oidc,s3,security-groups,efs,redis,aurora,acm,cf-prefix,ses,eb,network-bind,alb-lock,ssm,state`). |
| `--config FILE` | Sources variable overrides from a file. |
| `--allow-prod` | Required safety gate when `--env` contains `prod`. |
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
| `--state FILE` | Loads resource IDs from `.rebuild-state/<env-slug>.env`. |
| `--region`, `--env`, `--domain`, `--db-cluster`, `--redis-id`, `--efs-id`, `--bucket`, `--alb-dns` | Manual overrides when not using `--state`. |
| `--origin-header-name` / `--origin-header-secret` | Tests the valid secret-header allow path against the ALB. |
| `--run-ssm` | Executes read-only checks on 1 EC2 node via SSM (`00-real-ip.conf`, CA bundles, `sys-test.php` absence, EFS write+`flock` as `webapp`, Redis verified TLS+AUTH+PING, Aurora `Ssl_cipher`, plaintext DB refusal). |
| `--strict` | Exits non-zero on `WARN` in addition to `FAIL`. *(No VPC/subnet flags; reads VPC/state from `--state`.)* |

---

## Production Rebuild / Cutover

Only after staging deploys cleanly and passes `03-verify-stack.sh --run-ssm`:

> **Issue fresh mTLS client certs for production (recommended):** Re-run step 3 of **Creating the Custom CA PEM** inside `./cf-aop` to issue a fresh `client.crt` and `client.key` with `-subj "/CN=learn.maruacademy.com.au"` (you can keep the same `cf-aop-ca.pem` root CA, or generate a separate CA for strict staging/production isolation), then upload the new `client.crt` and `client.key` to Cloudflare Authenticated Origin Pulls.
>
> ```bash
> openssl req -newkey rsa:2048 -nodes -keyout client.key \
>   -subj "/CN=learn.maruacademy.com.au" \
>   -out client.csr
> openssl x509 -req -in client.csr -CA cf-aop-ca.pem -CAkey ca.key -CAcreateserial \
>   -out client.crt -days 825 -sha256 -extfile client.ext
> openssl verify -CAfile cf-aop-ca.pem client.crt
> ```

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

## Network Architecture (Least-Cost Custom VPC)

Step `vpc` creates an isolated, idempotent VPC per environment with no NAT Gateway or paid Interface VPC endpoint fees:

* **2 public subnets** (`Tier=public`, `--no-map-public-ip-on-launch`): host the internet-facing ALB and EB EC2 instances. EC2 requests public IPv4 strictly for outbound traffic (`dnf`, Moodle plugins, SSM, Cloudflare API, reCAPTCHA Enterprise); `network-bind` strips `0.0.0.0/0` and `::/0` ingress on EC2 ports `22`, `80`, and `443` so only the ALB SG can reach EC2.
* **2 isolated data subnets** (`Tier=data`, `--no-map-public-ip-on-launch`): host Aurora Serverless v2 (`--no-publicly-accessible`), ElastiCache Redis, and EFS mount targets. Their route table (`<vpc-name>-data-rt`) has no `0.0.0.0/0` route.
* **Free S3 Gateway VPC endpoint** (`com.amazonaws.<region>.s3`): attached to both `<vpc-name>-pub-rt` and `<vpc-name>-data-rt`.
* **Main route table:** left untouched (local-only) so unassociated subnets never become public.
* **Subnet CIDR overrides:** optionally set `VPC_PUB_CIDR_1`, `VPC_PUB_CIDR_2`, `VPC_DB_CIDR_1`, and `VPC_DB_CIDR_2` to replace the auto-derived `.1.0/24`, `.2.0/24`, `.11.0/24`, and `.12.0/24` blocks.
* **AWS VPC quota:** AWS defaults to 5 VPCs per Region (including the default VPC). Re-runs reuse the existing VPC by matching tags `Name=<vpc-name>` and `ManagedBy=01-provision-infra.sh`.
* **State handoff:** `.rebuild-state/<env-slug>.env` persists `VPC_ID`, `VPC_NAME`, `VPC_CIDR`, `VPC_AZS`, `IGW_ID`, `PUB_RT_ID`, `DATA_RT_ID`, `S3_VPCE_ID`, `EC2_SUBNET_IDS`, `ALB_SUBNET_IDS`, `DB_SUBNET_IDS`, and `ASSOCIATE_PUBLIC_IP`.
* **Existing EB environments:** Elastic Beanstalk cannot move an environment between VPCs in place. Deploying into the new custom VPC requires launching a fresh environment (staging first, then blue/green cutover for production).

---

## Operational Notes

* **Private EC2 subnet override without NAT:** The default custom VPC places EB EC2 in outbound-only public subnets so boot-time downloads work without a NAT Gateway. If you override `--ec2-subnet-ids` with private subnets that lack outbound egress, commit `global-bundle.pem` into the repository and copy it locally instead of letting `.ebextensions/03-rds-ca-bundle.config` download it over HTTPS.
* **No secrets in logs or Git:** Never commit `.rebuild-state/*.env`, `moodle_infra_provision.log`, `ses-smtp-*.txt`, or `ca.key`/`client.key` (and ensure `cf-aop-ca.pem` stays outside the repo root if you do not want it bundled in deploys).
* **Aurora SSL mode:** `01-provision-infra.sh` defaults `MOODLE_DB_SSL_MODE` to `verify-full` when `--db-require-tls ON`. Confirm compatibility in staging with `03-verify-stack.sh --run-ssm` before cutting over production.
