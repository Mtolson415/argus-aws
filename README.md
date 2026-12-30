[![Argus by Michael Tolson · View the architecture](docs/mt-access.svg)](docs/architecture.md)

[Quick start](#quick-start) · [Design](#design) · [Local playground](#local-playground) · [Verification](#verification) · [Docs](#docs) · [Maintenance](#maintenance)

# Argus — AWS Out-of-Band Access & Threat Detection

**How do you detect misuse of an administrative session when no inbound ports are open?**

Terraform builds the management plane. AWS Systems Manager Session Manager provides shell access and port forwarding. The detection layer pairs EventBridge, Lambda, DynamoDB and SNS with Sigma rules. AWS CDK for Python defines the detection infrastructure.

Start with the [local playground](#local-playground) to explore the Terraform foundation, generate synthetic events and run cloud-init VMs with rootless Podman. You can do this without an AWS account.

**Status** · v0.2.0 · single-account AWS lab (us-east-1) with a Linux/rootless Podman local playground. The Terraform foundation and local playground are verified here; the live AWS `terraform apply` and `cdk deploy` remain an operator step in the [runbook](docs/runbook.md).

> [!WARNING]
> **Before setup · own-account lab only.** Everything here targets lab resources in **your own AWS account**; do not run it against an employer, third-party, or production environment. The attack simulations create and remove IAM test artifacts, stop your lab CloudTrail logging for about five seconds, remove the log bucket's public-access block for about five seconds (both restored by `trap`), open a short SSM session and generate synthetic telemetry. Teardown empties the Object-Locked bucket using `GOVERNANCE` bypass. The local playground binds all GUIs and services to `127.0.0.1`; host package installation uses `PRIV_CMD=admin` (falling back to `sudo` if absent) and VMs never elevate. See [SECURITY.md](SECURITY.md).

## Quick start

### Local playground — no AWS account (verified)

Requires Linux with rootless Podman, Python 3.11+ and Node.js; QEMU/KVM is needed only for the optional VMs. No Docker daemon and no admin/sudo are required when the host packages are already present.

```sh
git clone https://github.com/Mtolson415/argus-aws.git
cd argus-aws/playground/podman
./install.sh --yes
./gui.sh
```

Expect `verify: 18 checks passed` and three loopback GUIs: portal at `http://127.0.0.1:8088/`, Floci Web Console at `http://127.0.0.1:4500/`, and DynamoDB Admin at `http://127.0.0.1:8001/`. The `oob-synth` container starts populating findings, logs, S3 objects and EventBridge events. To stop the containers while keeping data: `./down.sh`. To remove everything the playground created (containers, network, volume, images and `$OOB_DATA_DIR`): `./purge.sh --yes`.

After `./down.sh`, `./up-again.sh` restarts the stack, deploys the lab's Terraform foundation against Floci and verifies it.

Verified on Fedora 45 with rootless Podman 6.2.1. Known rootless limits: Floci cannot run nftables security-group enforcement, privileged systemd EC2 guests, EBS block attach, or SSM Session Manager S3/CloudWatch logging; see [playground/podman/README.md](playground/podman/README.md).

### AWS account — operator step (runbook)

Requires an AWS account, Terraform ≥ 1.6, AWS CLI v2, Python ≥ 3.11, Node.js with the CDK CLI, and the [Session Manager plugin](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-working-with-install-plugin.html). This path has not been executed end-to-end in this repository; follow [docs/runbook.md](docs/runbook.md) or the step-by-step [docs/real-use.md](docs/real-use.md).

Or run the deployment wrapper from the repository root — `./scripts/deploy-aws.sh` performs preflight checks, runs Terraform, bootstraps and deploys CDK, and prints next steps.

```sh
cd terraform
cp terraform.tfvars.example terraform.tfvars   # optionally set alert_email
terraform init && terraform apply

cd ../cdk
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
npm install -g aws-cdk
export CDK_DEFAULT_REGION=us-east-1
export ALERT_EMAIL="you@example.com"   # optional SNS email subscription
npx aws-cdk bootstrap "aws://$(aws sts get-caller-identity --query Account --output text)/us-east-1"
cdk deploy
```

Expect Terraform outputs for the lab host, log bucket and trail, then CDK outputs for the alert topic, findings tables and Lambda names. Undo with `scripts/teardown.sh` (CDK destroy → empties the Object-Locked bucket → Terraform destroy). See the cost estimates in [docs/cost.md](docs/cost.md): ~$1/month with the optional KMS key, plus public IPv4 while the host runs.

## Design

```mermaid
flowchart TB
  OP["Operator laptop<br/>MFA-authenticated, short-lived credentials"]

  subgraph AWS["AWS us-east-1 — single account"]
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

**One operator request.** The operator obtains MFA-derived temporary credentials and starts an SSM Session Manager port-forward to `127.0.0.1:8443` on the lab host. The SSM agent opens an outbound WebSocket, so the security group still has zero ingress rules. A `curl` call then presents a client certificate signed by the lab CA; the mock PiKVM service checks mutual TLS and the client CN allowlist, logs every request (including `403` rejections) as JSONL to CloudWatch Logs, and Session Manager streams the transcript to CloudWatch Logs and the Object-Locked S3 bucket.

**Detection path.** CloudTrail management events reach EventBridge on the default bus; rules invoke Lambda handlers that write normalized findings to DynamoDB (`oob-lab-findings`, 90-day TTL) and publish to SNS. A stateful `login_anomaly` handler keeps a per-user source-IP baseline, and a daily `compliance_scan` checks trail logging, S3 public access, internet-facing admin ports and root MFA. Seven Sigma rules mirror the API/console detections and add the hardware-angle USB HID rule.

**Failure path.** If SSM is unavailable, the bootstrap-created `oob-breakglass` account plus EC2 Serial Console is the documented recovery route ([docs/runbook.md](docs/runbook.md)). The detection stack stays independent of the foundation: Terraform owns networking, IAM, CloudTrail, S3, KMS, SSM and EC2; CDK owns EventBridge, Lambda, DynamoDB and SNS; Terraform publishes a one-way `/oob/lab/*` SSM parameter contract that CDK resolves at deploy time.

**Key decision and cost.** The lab host sits in a public subnet with an Internet Gateway and a security group that declares no ingress rules. This avoids the recurring costs of a NAT gateway (~$32/month) and three VPC interface endpoints (~$22/month). The trade-off is a public IPv4 billed while the instance runs (~$3.65/month if left on; $0 while stopped). The production reference design moves to private subnets with SSM interface endpoints, a real PiKVM dialing outbound, `step-ca`, GuardDuty/Security Hub/Config and a separate log-archive account. Every cost-driven substitution is recorded in [docs/decisions.md](docs/decisions.md).

### Detection coverage

| Detector | What it catches | Rule / handler | Sigma rule | Own-account simulation |
|---|---|---|---|---|
| `OOB-AUTH-001` | Root console sign-in (success or failure) | `RuleRootConsoleLogin` → `notify_finding` | `root_console_login.yml` | manual (root) |
| `OOB-AUTH-002` | Console login from a new source IP within 1h (impossible-travel proxy) | `RuleConsoleLoginAnomaly` → `login_anomaly` | — | `06_console_login_anomaly.md` |
| `OOB-IAM-001` | IAM access key created | `RuleIamAccessKeyOrLoginProfileCreated` → `notify_finding` | `iam_access_key_or_login_profile_created.yml` | `01_iam_access_key_created.sh` |
| `OOB-IAM-002` | Console login profile created/modified | same rule | same file | manual |
| `OOB-IAM-003` | IAM policy attach/write (privilege escalation path) | `RuleIamPrivilegeEscalationPolicyWrite` → `notify_finding` | `iam_privilege_escalation_policy_write.yml` | `02_iam_privesc_admin_attach.sh` |
| `OOB-LOG-001` | CloudTrail StopLogging / DeleteTrail / UpdateTrail / PutEventSelectors | `RuleCloudTrailTampering` → `notify_finding` | `cloudtrail_logging_tampering.yml` | `03_cloudtrail_tamper.sh` |
| `OOB-SSM-001` | SSM Session Manager `StartSession` | `RuleSsmSessionStarted` → `notify_finding` | `ssm_session_started.yml` | `05_ssm_session_started.sh` |
| `OOB-S3-001` | Bucket policy / ACL / public-access-block changes | `RuleS3BucketAccessControlsModified` → `notify_finding` | `s3_bucket_access_controls_modified.yml` | `04_s3_public_access_block_deleted.sh` |
| `OOB-USB-001` | Unknown USB HID attached, then new outbound egress within 5 min | `detections/correlation/hid_proxy_correlator.py` | `unrecognized_usb_hid_device.yml` | `simulate_hid_proxy_event.py` |
| `OOB-CFG-001..004` | Trail not logging · S3 log bucket public · admin port open to world · root MFA off | `RuleDailyComplianceScan` → `compliance_scan` | — | break a control, wait for the scan |

Full mapping, telemetry and tuning notes: [docs/detections.md](docs/detections.md).

### Repository layout

| Path | Purpose |
|---|---|
| `terraform/` | Foundation: VPC, zero-ingress SG, EC2 lab host + cloud-init, IAM role/operator policy, CloudTrail + Object Lock S3, KMS CMK, Session Manager preferences, break-glass, budgets, `/oob/lab/*` outputs. |
| `lab/` | Runtime files injected by cloud-init: bootstrap, mock PiKVM (mTLS HTTPS API), OpenSSL PKI scripts, hardened systemd unit, CloudWatch agent config. |
| `cdk/` | Python CDK detection stack: 3 Lambdas, 2 DynamoDB tables, SNS topic, 8 EventBridge rules, scheduled compliance scan. |
| `detections/` | 7 Sigma rules plus the HID-proxy correlator and synthetic sample events. |
| `scripts/` | Own-account attack simulations (`scripts/attack/`), `deploy-aws.sh` deployment wrapper, operator port-forward helper, teardown and bucket-empty helpers. |
| `playground/podman/` | Rootless Podman local AWS playground: installer, Floci + Web Console + DynamoDB Admin + portal, `oob-synth` synthetic data machine, CloudTrail→EventBridge bridge, `terraform-local.sh`, rootless QEMU/KVM VMs. |
| `tests/`, `playground/podman/tests/` | 62 unit tests: Lambda classification, login baseline, compliance checks, HID correlation, Sigma structure, bridge and synthetic-data generators. |
| `docs/` | Architecture, STRIDE threat model, ADRs, real-use steps, runbook, cost, detection catalog, writeup, evidence templates. |

## Local playground

The playground runs on rootless Podman on `127.0.0.1` only and pins every image and tool version. It is the fastest way to see the lab work without an AWS account.

| Piece | Where / command |
|---|---|
| Portal, Floci Web Console, DynamoDB Admin | `http://127.0.0.1:8088/` · `http://127.0.0.1:4500/` · `http://127.0.0.1:8001/` |
| Floci AWS API | `http://127.0.0.1:4566` · `source playground/podman/env.sh` |
| Synthetic data machine (`oob-synth`) | `playground/podman/synth.sh status` — findings for all 13 detectors, baselines, S3 exports/audit/screenshots, log streams, SNS/SQS messages, CloudTrail-shaped EventBridge events, `/oob/synth/last-run` |
| Lab Terraform against Floci | `playground/podman/terraform-local.sh apply` — verified 39 resources created and destroyed |
| CloudTrail→EventBridge bridge | `playground/podman/bridge/cloudtrail_to_eventbridge.py --once` — verified forwarding `CreateAccessKey` and a synthetic root login through EventBridge to an SQS target |
| Real Linux VMs (rootless QEMU/KVM) | `playground/podman/vms/up-vm.sh lab-ubuntu --image ubuntu-2404` — verified Ubuntu 24.04 and Debian 12 boots, SSH, active `auditd`; no admin/sudo |

```sh
cd playground/podman
./status.sh                 # containers, endpoints, VMs
./synth.sh dry-run --count 5
./gui.sh
./logs.sh synth
```

Full commands, flags, pinned versions, rootless limits and troubleshooting: [playground/podman/README.md](playground/podman/README.md).

## Verification

```sh
python3 -m pytest -q tests playground/podman/tests   # 62 passed
```

| Check | Result |
|---|---|
| Unit tests — 42 repo + 20 playground (Lambda logic, correlator, Sigma structure, bridge, synthetic generators) | ✅ GitHub Actions + local |
| `terraform fmt -check -recursive` + `terraform validate` | ✅ CI (Terraform 1.9.8) |
| CDK synth — 31 resources, 8 EventBridge rules, 3 Lambdas | ✅ CI |
| Cloud-init render — gzip payload 5.5 KB (≤ 16 KB EC2 limit), YAML parsed | ✅ local |
| Local rootless Podman smoke — `verify.sh` 18 checks including Lambda create/invoke, GUIs and synthetic data | ✅ Fedora 45, rootless Podman 6.2.1 |
| Terraform foundation against Floci — 39 resources apply, then destroy | ✅ local playground |
| Bridge live check — CloudTrail history and synthetic root login delivered to an EventBridge→SQS rule | ✅ local playground |
| Rootless QEMU/KVM VMs — Ubuntu 24.04 + Debian 12 boot, SSH, `auditd` active | ✅ local playground |
| Live AWS `terraform apply` and `cdk deploy` | ⏳ operator step in [runbook](docs/runbook.md) — not executed in this repository |
| CDK deploy against Floci | ⏳ not exercised; `oob-synth` pre-creates the two detection tables, so stop it and remove those tables first |

CI is [`.github/workflows/ci.yml`](.github/workflows/ci.yml). Evidence capture templates are in [docs/evidence/](docs/evidence/README.md).

## Docs

- [Architecture](docs/architecture.md) — components, trust boundaries, data flows, production variant
- [Threat model](docs/threat-model.md) — STRIDE, assets, control and detection mapping
- [Decisions (ADRs)](docs/decisions.md) — network design, OSS substitutes, Terraform/CDK ownership, mock PiKVM, single-account limits
- [Real-use steps](docs/real-use.md) — clone to running lab in your own AWS account, scripted deploy, operator MFA, detection tests, teardown
- [Runbook](docs/runbook.md) — deploy, operator MFA setup, mTLS access, break-glass, attack simulations, teardown
- [Cost](docs/cost.md) — operating costs and optional upgrades
- [Detections](docs/detections.md) — detector catalog, telemetry and tuning
- [Writeup](docs/writeup.md) — portfolio narrative and lessons learned
- [Evidence](docs/evidence/README.md) — what to capture after deployment
- [Local playground](playground/podman/README.md) — rootless Podman stack, GUIs, synthetic data machine, VMs
- [Security & authorized use](SECURITY.md) · [Changelog](CHANGELOG.md) · [License](LICENSE)

## Maintenance

- **Issues and feedback:** open an issue on [GitHub](https://github.com/Mtolson415/argus-aws/issues). This is a personal portfolio lab, not a supported production service.
- **Security reports:** follow [SECURITY.md](SECURITY.md); contact [@Mtolson415](https://github.com/Mtolson415) privately for credential or vulnerability reports rather than opening a public issue.
- **Contributions:** issues and corrections are welcome; external code contributions are not requested. Preserve attribution and license terms.
- **License:** MIT © Michael A. Tolson — see [LICENSE](LICENSE).

[Michael Tolson](https://miketolson.com/) · [GitHub](https://github.com/Mtolson415) · [LinkedIn](https://www.linkedin.com/in/tolsonm)
