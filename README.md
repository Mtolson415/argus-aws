# aws-oob-detection-lab

A defensive AWS security lab that **builds a hardened, no-inbound-ports out-of-band (OOB) management plane** and then **proves it can detect abuse of the same control plane**.

- **Project A — OOB management architecture:** a cloud-hosted EC2 "lab host" running a mock PiKVM/IP-KVM appliance behind mutual TLS, reachable only through AWS Systems Manager (SSM) Session Manager, with an OpenSSL internal CA, IAM least-privilege operator access, CloudTrail + Object Lock logging, and encrypted Session Manager logs.
- **Project B — Detection lab:** EventBridge → Lambda detections on CloudTrail management events, a DynamoDB evidence store, SNS alerting, a scheduled compliance scan, Sigma rules, and own-account attack simulations that prove each detection fires.

> **Authorized use only.** Everything here targets lab resources in **your own AWS account**. The attack simulations only create/remove IAM test artifacts, briefly toggle your own lab logging/access settings (and restore them), start a session to your own instance, and generate synthetic telemetry. No employer, third-party, or production environment is involved. See [SECURITY.md](SECURITY.md).

---

## Architecture

```mermaid
flowchart TB
  OP["Operator laptop<br/>MFA-authenticated, short-lived credentials"]

  subgraph AWS["AWS us-east-1 — single account (free-tier lab)"]
    subgraph VPC["VPC 10.20.0.0/16 — SG has zero ingress rules"]
      subgraph EC2["lab-host EC2 t2.micro"]
        MOCK["mock-pikvm API<br/>127.0.0.1:8443 · mTLS required"]
        PKI["OpenSSL internal CA<br/>server + client certificates"]
        CW["CloudWatch agent"]
      end
    end
    SSM["SSM Session Manager<br/>shell + port-forwarding"]
    CWLOG["CloudWatch Logs<br/>/aws/oob/ssm · /aws/oob/lab-host"]
    S3["S3 log bucket<br/>versioned · Object Lock · TLS-only"]
    CT["CloudTrail trail"]
    EB["EventBridge rules"]
    FN["Lambda handlers"]
    DDB["DynamoDB<br/>findings + login baseline"]
    SNS["SNS alert topic"]
  end

  OP -->|"SSM StartSession / port-forward"| SSM
  SSM -->|"localhost:8443 tunnel"| MOCK
  EC2 --> CW --> CWLOG
  SSM --> CWLOG
  CT --> S3
  CT --> EB --> FN --> DDB
  FN --> SNS
```

**Access path:** operator (MFA) → SSM Session Manager → port-forward to `127.0.0.1:8443` on the lab host → `curl` with a client certificate signed by the lab CA → mock PiKVM API. No SSH, no inbound security group rules, no public listener on the mock appliance.

**Detection path:** CloudTrail management events → EventBridge (default bus, free) → Lambda → DynamoDB findings (90-day TTL) + SNS email. A daily Lambda runs free-tier compliance checks. Sigma rules in [`detections/sigma/`](detections/sigma) mirror the EventBridge rules and add the hardware-angle USB HID rule.

---

## Detection coverage

| Detector | What it catches | Rule / handler | Sigma rule | Attack sim |
|---|---|---|---|---|
| `OOB-AUTH-001` | Root console sign-in (success or failure) | `RuleRootConsoleLogin` → `notify_finding` | `root_console_login.yml` | manual (root) |
| `OOB-AUTH-002` | Console login from a new source IP within 1h (impossible-travel proxy) | `RuleConsoleLoginAnomaly` → `login_anomaly` | — | `06_console_login_anomaly.md` |
| `OOB-IAM-001` | IAM access key created | `RuleIamAccessKeyOrLoginProfileCreated` → `notify_finding` | `iam_access_key_or_login_profile_created.yml` | `01_iam_access_key_created.sh` |
| `OOB-IAM-002` | Console login profile created/modified | same rule | same file | manual |
| `OOB-IAM-003` | IAM policy attach/write (privilege escalation path) | `RuleIamPrivilegeEscalationPolicyWrite` → `notify_finding` | `iam_privilege_escalation_policy_write.yml` | `02_iam_privesc_admin_attach.sh` |
| `OOB-LOG-001` | CloudTrail StopLogging/DeleteTrail/UpdateTrail/PutEventSelectors | `RuleCloudTrailTampering` → `notify_finding` | `cloudtrail_logging_tampering.yml` | `03_cloudtrail_tamper.sh` |
| `OOB-SSM-001` | SSM Session Manager `StartSession` | `RuleSsmSessionStarted` → `notify_finding` | `ssm_session_started.yml` | `05_ssm_session_started.sh` |
| `OOB-S3-001` | Bucket policy/ACL/public-access-block changes | `RuleS3BucketAccessControlsModified` → `notify_finding` | `s3_bucket_access_controls_modified.yml` | `04_s3_public_access_block_deleted.sh` |
| `OOB-USB-001` | Unknown USB HID attached, then new outbound egress within 5 min | `detections/correlation/hid_proxy_correlator.py` | `unrecognized_usb_hid_device.yml` | `simulate_hid_proxy_event.py` |
| `OOB-CFG-001..004` | Trail not logging · S3 log bucket public · admin port open to world · root MFA off | `RuleDailyComplianceScan` → `compliance_scan` | — | break a control and wait for the scan |

Full mapping, telemetry, and tuning notes: [`docs/detections.md`](docs/detections.md).

---

## Repository layout

```
terraform/                 Foundation infrastructure (Terraform, AWS provider ~>5.60)
  bootstrap/               Optional S3 remote-state bucket
  compute.tf               EC2 lab host + cloud-init wiring
  network.tf               VPC, public subnet, zero-ingress SG, egress rules
  iam.tf                   Instance role + least-privilege operator user (MFA deny policy)
  logging.tf               CloudTrail, Object Lock S3 bucket, CloudWatch log groups
  kms.tf                   Optional CMK for log groups
  ssm.tf                   Session Manager preferences (S3 + CloudWatch logging)
  breakglass.tf            Generated break-glass password in SSM SecureString
  budgets.tf               Monthly AWS Budgets guardrail
  outputs.tf               Outputs + /oob/lab/* SSM parameter contract
lab/                       Runtime files injected via cloud-init
  bootstrap.sh             Installs SSM/CloudWatch agents, PKI, mock PiKVM, break-glass user
  mock-pikvm/              mock_pikvm.py (mTLS HTTPS API) + hardened systemd unit
  pki/                     gen-pki.sh (internal CA + mTLS certs), issue-client.sh
  cloudwatch-agent/        Log shipping configuration
cdk/                       Detection stack (AWS CDK for Python)
  stacks/detection_stack.py
  lambdas/                 notify_finding · login_anomaly · compliance_scan
detections/
  sigma/                   7 Sigma rules (AWS CloudTrail + Windows USB HID)
  correlation/             HID-proxy correlator + synthetic sample events
scripts/
  attack/                  Own-account attack simulations (01-05 scripts, 06 manual, HID sim)
  operator_port_forward.sh SSM port-forward helper
  teardown.sh, empty_bucket.py
playground/podman/         Rootless Podman local AWS playground: installer, Floci + GUI consoles,
                           Terraform override, CloudTrail→EventBridge bridge, synthetic data
                           machine (oob-synth), rootless QEMU/KVM VMs
docs/                      Architecture, threat model, ADRs, runbook, cost, detections, writeup, evidence
tests/                     42 unit tests (pytest) for handlers, correlator, Sigma structure
```

---

## Quickstart

Prerequisites: AWS account (single account, `us-east-1` recommended), Terraform ≥ 1.6, AWS CLI v2, Python ≥ 3.11, Node.js (for the CDK CLI), the [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html).

```bash
# 1. Foundation (Terraform) — create the VPC, IAM, logging, lab host, mock PiKVM
cd terraform
cp terraform.tfvars.example terraform.tfvars   # optionally set alert_email
terraform init && terraform apply

# 2. Detection stack (CDK, Python) — reads /oob/lab/* SSM params written by Terraform
cd ../cdk
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
npm install -g aws-cdk   # if you do not already have the CDK CLI
export CDK_DEFAULT_REGION=us-east-1
export ALERT_EMAIL="you@example.com"   # optional: SNS email subscription
npx aws-cdk bootstrap "aws://$(aws sts get-caller-identity --query Account --output text)/us-east-1"  # first time only
cdk deploy
```

Then follow [`docs/runbook.md`](docs/runbook.md) to set up the operator, connect to the mock PiKVM over mTLS, run the attack simulations, and capture evidence.

Tear down with `scripts/teardown.sh` (destroys the CDK stack first, empties the Object-Locked bucket with GOVERNANCE bypass, then destroys Terraform).

### Local playground — rootless Podman, no AWS account

`playground/podman/` installs and runs a local AWS playground with **rootless Podman only**:

```bash
cd playground/podman
./install.sh --yes              # pulls pinned images, installs user tools, starts Floci + GUIs, verifies
./gui.sh                        # opens the portal / Floci Web Console / DynamoDB Admin
./terraform-local.sh apply      # runs the lab's Terraform foundation against Floci
./vms/up-vm.sh lab-ubuntu       # boots a real cloud-init Ubuntu VM via rootless QEMU/KVM
```

It ships a **web GUI** (Floci Console + DynamoDB Admin + a local portal), a CloudTrail→EventBridge bridge for
the CDK detections, an **`oob-synth` synthetic data machine** container (findings, logs, S3 objects, SNS/SQS,
CloudTrail-shaped EventBridge events for every detector), own-account attack-simulation compatibility, and
rootless QEMU/KVM VMs for real Linux security practice. Host elevation (`PRIV_CMD=admin`, falling back to `sudo`) is used only to install missing
host packages; VMs never use it. Full details, verified behavior and known Floci rootless limits:
[`playground/podman/README.md`](playground/podman/README.md).

---

## Cost (read this — “free tier” is not literally $0)

The lab is designed around the free tier **plus about $1–2/month** if you keep the instance up only when you need it:

| Item | Cost |
|---|---|
| t2.micro EC2 (750 h/month), 20 GiB gp3 EBS, DynamoDB on-demand, Lambda, EventBridge, SNS, CloudTrail mgmt events, S3 (small) | within free-tier allowances |
| Optional KMS CMK (`enable_kms_cmk = true`, default) | ~$1/month (set `false` for $0) |
| Public IPv4 on the lab host | ~$0.005/hour → **~$3.65/month if left running 24/7**; **$0 when the instance is stopped** |

**Recommended:** keep the lab host stopped (or destroy the stack) between sessions and start it only when demonstrating — that keeps spend at the ~$1 CMK line. A $5 monthly AWS Budgets alarm is created by Terraform. Full breakdown and upgrades: [`docs/cost.md`](docs/cost.md).

> Free-tier terms vary by account creation date; AWS has moved newer accounts to a credits-based model. Check your account's current free-tier plan before deploying.

---

## Validation status

| Check | Result |
|---|---|
| `pytest tests` (42 tests: Lambda logic, correlator, Sigma structure, compliance checks) | ✅ pass |
| `terraform fmt -recursive` + `terraform validate` (Terraform 1.9.8, AWS provider ~> 5.60) | ✅ valid |
| Cloud-init render (gzip payload 5.5 KB, ≤ 16 KB EC2 limit; YAML parsed) | ✅ verified locally |
| `python app.py` CDK synth (31 resources, 8 EventBridge rules, 3 Lambdas) | ✅ synthesized |
| Local mTLS smoke test (operator 200, non-allowlisted CN 403, no cert rejected, JSONL audit log) | ✅ pass |
| Live `terraform apply` / `cdk deploy` in an AWS account | ⏳ operator step — see runbook |
| Evidence captures after deployment | ⏳ template in [`docs/evidence/`](docs/evidence) |

---

## Production upgrades (documented, not deployed in the free-tier lab)

The free-tier lab deliberately swaps paid managed services for OSS/serverless equivalents. See [`docs/decisions.md`](docs/decisions.md) for the decision records and [`docs/architecture.md`](docs/architecture.md) for the production reference design:

- Separate OOB account + log-archive account, SCPs, IAM Identity Center permission sets
- Private subnets + VPC interface endpoints (SSM, SSM messages, EC2 messages), no IGW/NAT on the lab host
- Real PiKVM/JetKVM dialing outbound over WireGuard/Headscale or AWS IoT Secure Tunneling
- `step-ca` for automated mTLS issuance/rotation instead of OpenSSL scripts
- GuardDuty, Security Hub, AWS Config, multi-region organization trail, COMPLIANCE-mode Object Lock

---

## Docs

- [Architecture](docs/architecture.md) — components, trust boundaries, data flows, production variant
- [Threat model](docs/threat-model.md) — STRIDE, assets, control and detection mapping
- [Decisions (ADRs)](docs/decisions.md) — lab/production boundary, free-tier network, OSS substitutes, Terraform/CDK ownership, mock PiKVM, single-account limits
- [Runbook](docs/runbook.md) — deploy, operator setup, mTLS access, break-glass, attack simulations, evidence capture, teardown
- [Cost](docs/cost.md) — free-tier accounting and paid upgrades
- [Detections](docs/detections.md) — detector catalog and telemetry
- [Writeup](docs/writeup.md) — portfolio narrative and lessons learned
- [Evidence](docs/evidence/README.md) — what to capture after deployment

Author: Michael A. Tolson · License: [MIT](LICENSE)
