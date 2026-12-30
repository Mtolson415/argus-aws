# Architecture

## Goals

1. **Operate a headless lab host out-of-band** without opening any inbound ports: reach an IP-KVM-style appliance (console, HID input, power control, screen capture) through identity-based access with an audit trail.
2. **Detect misuse of the same plane** — credential creation, privilege escalation, logging tampering, unexpected sessions, login anomalies, and the hardware-angle "unknown USB HID + new egress" pattern.
3. **Stay inside free-tier economics** while documenting the production-grade alternative for every cost-driven shortcut (see [decisions.md](decisions.md)).

## Lab deployment vs production reference

| Concern | Lab (deployed by Terraform/CDK) | Production reference design |
|---|---|---|
| Accounts | single account, `us-east-1` | OOB account + log-archive account under AWS Organizations, SCPs, IAM Identity Center |
| Network | public subnet + IGW + SG with **zero ingress rules**; egress 53/80/443 | private subnets, VPC interface endpoints (`ssm`, `ssmmessages`, `ec2messages`), S3 gateway endpoint, no IGW/NAT |
| OOB appliance | EC2 `t2.micro` mock PiKVM behind mTLS on `127.0.0.1:8443` | real PiKVM/JetKVM at the lab, dialing outbound WireGuard/Headscale or AWS IoT Secure Tunneling |
| Management access | SSM Session Manager (shell + port-forward) using an MFA-gated IAM user | SSM Session Manager with IAM Identity Center permission sets, MFA, short-lived credentials |
| Internal PKI | OpenSSL CA + `gen-pki.sh` on the host | `step-ca` (ACME, automated issuance and rotation) |
| Logs | CloudTrail → S3 (Object Lock GOVERNANCE, 30 d); CloudWatch Logs 7 d; one CMK | org trail multi-region → log-archive account, Object Lock COMPLIANCE; GuardDuty, Security Hub, Config |
| Detections | EventBridge → Lambda → DynamoDB + SNS; daily compliance Lambda; Sigma rules | same + GuardDuty, Security Hub, OpenSearch/Athena SIEM, paging integration |

## Components (lab)

### Network (`terraform/network.tf`)
- VPC `10.20.0.0/16`, single public subnet `10.20.10.0/24`, Internet Gateway and default route.
- `oob-lab-lab-host` security group declares **no ingress rules**. Egress is limited to VPC DNS (53), HTTPS (443) and HTTP (80, for Ubuntu package mirrors).
- Why public + IGW: the SSM and CloudWatch agents need to reach AWS APIs. A NAT Gateway (~$32/mo) or three VPC interface endpoints (~$22/mo) would break the free-tier target. The instance has a public IPv4 (billed hourly while running — see [cost.md](cost.md)) but **no listener and no inbound rule**, so there is no inbound network path to it.

### Lab host (`terraform/compute.tf`, `lab/`)
- Ubuntu 22.04 `t2.micro`, 20 GiB encrypted gp3 root volume, IMDSv2 required (`http_tokens = "required"`, hop limit 1).
- Cloud-init (gzip multipart, ~5.5 KB compressed) writes runtime files under `/opt/oob/` and runs `bootstrap.sh`:
  - installs `amazon-ssm-agent` and starts it (instance profile: `AmazonSSMManagedInstanceCore`, `CloudWatchAgentServerPolicy`),
  - generates the internal CA and mTLS certs with `gen-pki.sh` (CA, server cert for `mock-pikvm.internal`/`localhost`/`127.0.0.1`, client cert `CN=operator`),
  - installs and starts `mock-pikvm.service` (hardened systemd unit, unprivileged `oob` user, no capabilities, strict filesystem protections),
  - installs the CloudWatch agent to ship `/var/log/oob/*.log` to `/aws/oob/lab-host`,
  - creates `oob-breakglass` local user with the password stored in SSM SecureString `/oob/lab/breakglass-password`.
- **mock PiKVM API** (`lab/mock-pikvm/mock_pikvm.py`): Python stdlib HTTPS server on `127.0.0.1:8443`.
  - TLS 1.2+, **mutual TLS required** (`ssl.CERT_REQUIRED` against the lab CA), client CN must be in the allowlist (`operator` by default).
  - Endpoints: `GET /api/status`, `GET /api/screen` (SVG "capture"), `POST /api/power` (`on|off|reset`), `POST /api/hid` (`keys`/`text`).
  - Every request (allowed or rejected) is appended as JSONL to `/var/log/oob/mock-pikvm.log` and shipped to CloudWatch Logs.

### Identity and access (`terraform/iam.tf`)
- **Lab host role** (`oob-lab-lab-host`): SSM core + CloudWatch agent managed policies, inline `ssm:GetParameter` on the break-glass parameter only, and `kms:Decrypt` restricted by `kms:ViaService = ssm.<region>.amazonaws.com`.
- **Operator user** (`oob-operator`, `/lab/` path, no credentials created by Terraform):
  - `ssm:StartSession` only on the lab instance and the two session documents, `ssm:TerminateSession`/`ResumeSession` on its own sessions,
  - session log delivery to S3 prefix `ssm-sessions/*` and CloudWatch log group `/aws/oob/ssm`,
  - read access to logs and the findings table for investigation,
  - optional explicit-deny policy requiring MFA (`BoolIfExists aws:MultiFactorAuthPresent = false`) for `ssm:StartSession`,
  - optional KMS permissions on the lab CMK for encrypted session logs.
- No SSH key pair, no inbound rule, no access keys in Terraform.

### Logging and audit (`terraform/logging.tf`, `terraform/ssm.tf`, `terraform/kms.tf`)
- **S3 log bucket** `oob-lab-logs-<account>-<region>`: versioning, Object Lock enabled with default GOVERNANCE retention 30 days, SSE-S3, full public-access block, bucket policy allowing only CloudTrail delivery and denying insecure transport.
- **CloudTrail** `oob-lab-trail`: management events, single region, global service events, log-file validation on. Management events are also delivered to EventBridge on the default bus at no extra cost — that is the detection input.
- **CloudWatch Logs**: `/aws/oob/ssm` (Session Manager transcripts, 7 days) and `/aws/oob/lab-host` (bootstrap, mock PiKVM audit log, 7 days), encrypted with the lab CMK when `enable_kms_cmk = true`.
- **Session Manager preferences** (`SSM-SessionManagerRunShell` document): S3 logging under `ssm-sessions/`, CloudWatch Logs streaming, idle timeout 10 min, max session 60 min, Kubernetes-style `runAs` disabled.
- **Break-glass**: password in SSM SecureString, readable only by the instance role and account administrators. EC2 Serial Console is the recovery path if SSM is unavailable (account-level setting must be enabled by the operator; see runbook).

### Detection stack (`cdk/`, Python)
- **SNS** `oob-lab-alerts` (optional email subscription through `ALERT_EMAIL`).
- **DynamoDB**: `oob-lab-findings` (PK `finding_id`, SK `detected_at`, TTL 90 days) and `oob-lab-login-baseline` (PK `username`).
- **Lambdas** (Python 3.12, 128 MB, 30–60 s, one-week log retention):
  - `oob-lab-notify-finding` — classifies matched CloudTrail events, writes findings, publishes SNS;
  - `oob-lab-login-anomaly` — baseline per-username console login source IP, flags rapid IP changes;
  - `oob-lab-compliance-scan` — daily checks (trail logging, bucket public-access block, open admin ports, root MFA).
- **EventBridge rules** (8 total): five CloudTrail management-event API rules (IAM access key/login profile, IAM privilege escalation, CloudTrail tampering, SSM StartSession, S3 access controls), one root console sign-in rule, one console-login anomaly rule, and one daily compliance-scan schedule.
- **Terraform → CDK contract**: Terraform publishes `/oob/lab/{region,instance-id,log-bucket,trail-name,log-group-ssm,log-group-host}`; the CDK stack resolves `/oob/lab/log-bucket` and `/oob/lab/trail-name` through SSM dynamic references in Lambda environment variables.

## Data flows

### Operator access
1. Operator authenticates (MFA) and obtains short-lived credentials (`aws sts get-session-token` or Identity Center in production).
2. `aws ssm start-session` (shell) or `--document-name AWS-StartPortForwardingSession` (port 8443). Session Manager opens an outbound WebSocket from the SSM agent to AWS — no inbound rule is used.
3. A session transcript is streamed to CloudWatch Logs `/aws/oob/ssm` and S3 `ssm-sessions/`.
4. For the appliance API, the operator runs `curl` against `https://localhost:8443` with the CA cert, client cert and key. The mock PiKVM verifies the client certificate and CN, logs the request to JSONL, and CloudWatch agent ships it to `/aws/oob/lab-host`.

### Detection
1. CloudTrail records a management event and delivers it to EventBridge.
2. A rule matches (source/service + `detail.eventName`, or console sign-in attributes) and invokes a Lambda.
3. The Lambda classifies/normalizes the event, writes a TTL-bounded finding to DynamoDB, and publishes a summary to SNS.
4. Investigators query DynamoDB or Logs Insights. Sigma rules document the same logic for SIEM portability.

### Hardware-angle correlation (Phase 4)
`detections/correlation/hid_proxy_correlator.py` consumes synthetic events shaped like real endpoint/network telemetry (USB device attach + outbound connection) and emits `OOB-USB-001` when an unknown HID device is followed by egress within 300 seconds. The Sigma rule `unrecognized_usb_hid_device.yml` covers the Windows Security 6416 attach event; production would feed it from Sysmon/Security or Linux USBGuard/udev plus Zeek/EDR network events.

## Trust boundaries

1. **Internet → AWS**: no inbound rules; the only ingress-like path is the SSM service channel initiated outbound by the agent. (Production removes the public IPv4 too.)
2. **Operator → AWS control plane**: IAM-authenticated, MFA-gated for `StartSession` (optional flag, on by default), least-privilege policy, CloudTrail-audited.
3. **Operator → mock PiKVM**: inside the SSM tunnel, additionally protected by mTLS with CN allowlist; no bearer tokens on the wire.
4. **Instance → AWS APIs**: instance role (no static keys), IMDSv2-only; KMS decrypt via SSM only; S3 bucket policy denies non-TLS.
5. **Detection plane**: CDK-managed Lambdas and EventBridge rules are separate from the Terraform foundation so a compromise of one IaC pipeline does not silently rewrite the other.

## Failure modes

| Failure | Effect | Mitigation |
|---|---|---|
| SSM agent down | no shell/port-forward; instance appears offline | break-glass user + EC2 Serial Console (operator enables account setting); restart instance; CloudWatch agent logs remain until instance loss |
| CloudWatch agent down | logs stay local on instance | inspect via SSM shell; bootstrap is idempotent and can be re-run |
| mock-pikvm fails | appliance API unavailable | `systemctl status mock-pikvm` via SSM, journald logs, `Restart=on-failure` |
| Operator locked out | cannot start session | account admin retrieves/resets access; break-glass password is admin-readable in SSM |
| Instance terminated | root volume deleted (delete_on_termination) | re-run `terraform apply`; no persistent data is intended on the lab host |

## Production reference upgrades

1. Move to a dedicated OOB account; use AWS Organizations SCPs to block disabling CloudTrail/GuardDuty and to require MFA.
2. Replace the public subnet with private subnets + interface endpoints; keep no IGW/NAT on the host. Accept ~$22/month for three SSM endpoints or use a shared egress hub.
3. Replace the EC2 mock with (or connect alongside) a real PiKVM/JetKVM that dials outbound WireGuard/Headscale to a hub, or use AWS IoT Secure Tunneling with X.509 device certificates and destination allowlists.
4. Replace OpenSSL cert scripts with `step-ca` (or ACM Private CA + private CA issuer) for automated rotation; add expiry alarms.
5. Send the trail to a separate log-archive account with Object Lock COMPLIANCE and KMS CMK; enable GuardDuty, Security Hub, Config conformance packs.
6. Add a real SIEM (OpenSearch/Athena over CloudTrail + session logs) and route SNS to paging.
