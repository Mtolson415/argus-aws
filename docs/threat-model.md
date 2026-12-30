# Threat model

Scope: the single-account free-tier lab and the production reference design it documents. Method: STRIDE over the assets, actors and trust boundaries in [architecture.md](architecture.md).

## Assets

| Asset | Why it matters |
|---|---|
| OOB control plane (SSM path to the lab host and mock PiKVM) | Control of the lab host and its simulated keyboard/mouse/power/screen |
| Operator identity (IAM user / future Identity Center) | Grants session access |
| CloudTrail trail + S3 log bucket | Evidence of all AWS API activity; tampering hides attacks |
| Session Manager transcripts + mock PiKVM audit log | Who did what through the management plane |
| Detection stack (rules, Lambdas, DynamoDB findings, SNS) | Visibility; disabling it blinds responders |
| Break-glass password (SSM SecureString) | Local serial-console recovery path |
| Lab host IAM role | Can read the break-glass secure string, write logs, manage SSM session |

## Actors

1. **External attacker** with no AWS credentials, scanning the internet.
2. **Compromised or malicious operator credentials** (phishing, leaked temporary credentials).
3. **Malicious insider / compromised admin** with legitimate AWS permissions.
4. **Rogue hardware** (e.g., an unauthorized USB HID / IP-KVM proxy attached to a host).
5. **Accidental misconfiguration** (public bucket, open security group, logging disabled).

## Trust boundaries

- Internet ↔ AWS network (lab host has public IPv4 but zero ingress rules).
- Operator browser/CLI ↔ AWS control plane (IAM auth, MFA).
- SSM tunnel ↔ mock PiKVM (mTLS client cert + CN allowlist).
- Lab host ↔ AWS APIs (instance role, IMDSv2-only, TLS-only bucket policy).
- Foundation IaC (Terraform) ↔ detection IaC (CDK) — separate state, one-way SSM contract.

## STRIDE analysis

### Spoofing

| Threat | Control in lab | Detection / test |
|---|---|---|
| Unauthenticated caller reaches mock PiKVM | SG zero ingress; service listens on `127.0.0.1:8443`; mTLS required | TLS handshake fails without a client cert (verified locally: HTTP 000) |
| Wrong client certificate used | Client CN allowlist (`operator`) | Non-allowlisted CN returns 403 and is audit-logged (verified locally: `alice` → 403) |
| Stolen operator long-lived credentials used from a new location | `require_operator_mfa` explicit-deny on `StartSession`; use of temporary MFA-derived credentials | `OOB-AUTH-002` console login anomaly; `OOB-SSM-001` flags any session (unexpected principal review via Sigma filter) |
| Root account used by attacker | Root should not be used; MFA expected | `OOB-AUTH-001` (CRITICAL on success) |
| Rogue identity created | Least privilege; CloudTrail | `OOB-IAM-001` (access key/login profile), `OOB-IAM-002` |

### Tampering

| Threat | Control | Detection / test |
|---|---|---|
| Attacker stops or deletes CloudTrail | Trail + separate Object Lock bucket policy; bucket not writable by operator | `OOB-LOG-001` (CRITICAL); `scripts/attack/03_cloudtrail_tamper.sh` |
| Attacker weakens S3 log bucket (policy/ACL/public access block) | Public access block; bucket policy denies insecure transport; operator policy has no bucket-policy write | `OOB-S3-001`; `scripts/attack/04_s3_public_access_block_deleted.sh`; daily `OOB-CFG-002` |
| Logs edited or deleted | Object Lock GOVERNANCE 30 d + versioning; S3 access via TLS only | Not directly detected by EventBridge (data events are off for cost); production adds CloudTrail data events, Object Lock COMPLIANCE, separate account |
| Detection Lambdas/rules disabled | Detection stack in separate CDK state; `oob-operator` cannot modify EventBridge/Lambda | Production: SCPs and Security Hub control checks; lab: CloudTrail records changes by admins (acknowledged single-account gap, ADR-006) |
| Agent/CloudWatch agent disabled | Hardened systemd unit; bootstrap idempotent | Logs stop appearing; `OOB-CFG-001` catches trail, not agent — runbook includes manual `systemctl` check via SSM |
| Session transcripts suppressed | Preferences force S3 + CloudWatch; operator policy requires delivery permissions for session | Session failure/delivery error is visible in CloudTrail; production alarms on `ssm:StartSession` without matching log object |

### Repudiation

| Threat | Control | Detection / test |
|---|---|---|
| Operator denies an action | SSM transcripts to S3 + CloudWatch; mock PiKVM JSONL audit log with client CN and path; CloudTrail API history | CloudWatch Logs Insights queries in [runbook.md](runbook.md) |
| Attacker covers tracks by deleting findings | Findings table TTL 90 days; operator has read-only access; SNS email copy | Findings are also emitted to SNS and Lambda logs |

### Information disclosure

| Threat | Control | Detection / test |
|---|---|---|
| Screenshot/HID content exposed on the wire | Everything runs inside TLS 1.2+ mTLS or the SSM WebSocket over TLS; no public listener | — |
| S3 log bucket made public | Public access block; TLS-only bucket policy; operator lacks `s3:PutBucketPolicy` | `OOB-S3-001`, `OOB-CFG-002` |
| Credentials on the instance | No static keys; instance profile + IMDSv2 required (hop limit 1); break-glass password in SSM SecureString | CloudTrail records any `GetParameter` by the role |
| Secrets in git/state | `.gitignore` excludes state and cert material; no keys in Terraform | `SECURITY.md`; CI has no deploy credentials |
| Logs read by unauthorized principal | Operator policy limited to lab log groups/bucket; KMS CMK for log groups | CloudTrail/CloudWatch access logs |

### Denial of service

| Threat | Control | Detection / test |
|---|---|---|
| Attacker spams SSM sessions or mock API | IAM required; session duration caps (60 min) and idle timeout (10 min); port-forward session is client-initiated | `OOB-SSM-001` alerts on every StartSession; cost alarm |
| Instance/agent failure locks operator out | Break-glass local account + EC2 Serial Console; bootstrap re-runnable; `Restart=on-failure` | Runbook recovery section |
| Instance terminated | Re-run Terraform (no persistent data intended) | CloudTrail `TerminateInstances` |
| Budget abuse from runaway resources | AWS Budgets alarm at 80% actual / 100% forecast | SNS email from Budgets |

### Elevation of privilege

| Threat | Control | Detection / test |
|---|---|---|
| Attacker grants AdministratorAccess to a user/role | Operator policy cannot modify IAM; root MFA expected | `OOB-IAM-003`; `scripts/attack/02_iam_privesc_admin_attach.sh` |
| Attacker assumes the lab host role | Role trust restricted to `ec2.amazonaws.com`; no admin permissions on the role | CloudTrail `AssumeRole` (none expected for this role in normal operation) |
| Operator escalates via session | Session runs as `ssm-user` (not root by default), no `runAs` config; mock service runs as unprivileged `oob` | SSM transcripts show commands; production adds session `runAs` controls and command logging |
| Rogue USB HID / IP-KVM proxy on a host | Not attachable to cloud EC2; physical hosts rely on USB policy/allowlist | `OOB-USB-001` synthetic correlation + Sigma rule for Windows 6416 |

## Abuse cases explicitly out of scope / rejected

- Spoofing an employer's location or presence controls, or using an IP-KVM proxy to operate a third party's device deceptively. This repository does not implement that; the attack simulations are own-account only and the hardware-angle work is detection-only (`OOB-USB-001`).

## Residual risks (lab)

1. **Single account**: an administrator can stop the trail or delete detections — accepted for the free-tier lab, fixed by multi-account + SCPs in production.
2. **Public IPv4**: the host is addressable at the network layer even though no SG rule permits ingress; relies on SG default-deny and no public listener.
3. **GOVERNANCE Object Lock**: bypassable by principals with `s3:BypassGovernanceRetention` (used by teardown).
4. **OpenSSL manual PKI**: no automated rotation/revocation list; cert expiry is 365 days and manual.
5. **No GuardDuty threat intel**: login anomaly is a source-IP heuristic, not geo-IP/travel analysis.
6. **Instance-hours**: one always-on `t2.micro` consumes the whole 750-hour free allowance; adding instances requires stopping/starting.
