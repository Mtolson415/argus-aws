# Writeup: building an OOB management plane and proving it can be monitored

## The problem

Remote out-of-band management — reaching a machine's keyboard, video, power and console when the OS or network path is broken — is a legitimate infrastructure need. It is also a control that attackers and insiders abuse: a rogue IP-KVM or composite USB HID device attached to a host is one of the purest "hardware addition" attacks, and the AWS control plane it talks to (IAM, SSM, CloudTrail, S3) is exactly what an attacker tries to weaken once they have a foothold.

I wanted a portfolio project that showed both sides in one repository:

1. **Design and operate the hardened OOB control plane** on AWS with no inbound ports, strong identity, mTLS device authentication, and an audit trail.
2. **Build the detection engineering around it** — prove that credential creation, privilege escalation, logging tampering, unexpected sessions, login anomalies and a HID-proxy pattern are caught.

## Constraints

- **Single AWS account, us-east-1, near-free-tier.** That ruled out NAT Gateways, VPC interface endpoints, GuardDuty/Security Hub/Config, OpenSearch, ACM Private CA, and IoT Secure Tunneling. Each trade-off is recorded as an ADR.
- **One `t2.micro` (750 free hours).** Everything self-hosted is consolidated on one host: internal CA, mock appliance, agents, break-glass account.
- **No physical hardware.** The IP-KVM appliance is simulated in the cloud; the hardware-angle detection is therefore a synthetic-event correlation exercise with the real telemetry mapping documented.
- **Defensive scope.** The lab is own-account only. I explicitly did not build a way to spoof an employer's presence controls; the interesting, legitimate, and employable version of that idea is *operating* OOB management properly and *detecting* its abuse.

## What I built

### Foundation (Terraform)

- VPC with one public subnet, IGW, and a security group that declares **zero ingress rules**. Egress is limited to DNS, HTTP and HTTPS. The SSM and CloudWatch agents reach AWS outbound over 443.
- One `t2.micro` Ubuntu 22.04 host, IMDSv2 required, encrypted root volume, cloud-init (gzip multipart, ~5.5 KB) that writes runtime files and runs an idempotent bootstrap.
- **OpenSSL internal CA + mTLS**: server cert for the mock appliance, client cert for the operator, `issue-client.sh` for additional certs.
- **Mock PiKVM** Python stdlib HTTPS service on `127.0.0.1:8443` with `ssl.CERT_REQUIRED`, CN allowlist, endpoints for status/screen/power/HID, and JSONL audit logging. Hardened systemd unit (no capabilities, unprivileged user, strict filesystem protections).
- **SSM Session Manager** preferences: S3 + CloudWatch session logging, idle timeout, max duration. Operator IAM user with least privilege and an optional explicit-deny MFA policy; no credentials created by Terraform.
- **CloudTrail** trail into a versioned, Object-Locked (GOVERNANCE, 30 d) S3 bucket with public-access block and a TLS-only bucket policy; CloudWatch log groups with an optional CMK (~$1/month).
- Break-glass local account whose password lives in an SSM SecureString; AWS Budgets guardrail.

### Detection (AWS CDK for Python)

- EventBridge rules on CloudTrail management events (IAM access key/login profile, IAM privilege escalation writes, CloudTrail tampering, SSM `StartSession`, S3 access-control changes) plus console sign-in rules for root and for a per-user login baseline.
- Three Lambdas: generic finding normalizer (`notify_finding`), stateful login anomaly (`login_anomaly` with a DynamoDB baseline), and a daily compliance scan (CloudTrail logging, S3 public-access block, admin ports open to the world, root MFA).
- Findings stored in DynamoDB with 90-day TTL and published to SNS.
- Seven Sigma rules mirroring the logic, plus an HID-proxy correlator with synthetic telemetry and tests.
- **Terraform owns the foundation, CDK owns detection**, connected by a one-way SSM Parameter Store contract.

### Attack simulations (own account)

Scripts that create and delete an access key, attach and detach AdministratorAccess, stop and restore CloudTrail logging, remove and restore the bucket's public access block, start a 20-second SSM port-forward, and (manually) log in from two networks. Each maps to a detector and cleans up with `trap`.

## Validation

- 42 unit tests for Lambda classification, login baseline logic, compliance checks, HID correlation, and Sigma structure.
- `terraform fmt` and `terraform validate` pass (Terraform 1.9.8, AWS provider ~> 5.60); the cloud-init payload was rendered and parsed locally (5.5 KB compressed, under the 16 KB EC2 limit).
- CDK synth produces 31 resources including 8 EventBridge rules and 3 Lambdas.
- Local mTLS smoke test: operator cert gets `200`, a non-allowlisted CN gets `403`, a client without a cert fails the handshake, and the audit log captures every attempt.
- Live deployment and evidence capture are operator steps documented in `docs/runbook.md` and `docs/evidence/` (I did not deploy into an AWS account as part of building the repo).

## Cost-aware decisions that are easy to talk about in an interview

- **Why not VPC interface endpoints?** Three SSM endpoints cost ~$22/month; the public-subnet + zero-ingress-SG variant is free apart from the public IPv4 hourly charge, which stops when the instance is stopped. Production flips to private subnets + endpoints, documented in ADR-002.
- **Why not GuardDuty/Security Hub/Config?** They are the right production answer but not free. Writing the detections myself (including the login-anomaly baseline and compliance scan) demonstrates the underlying mechanics; ADR-003 maps each OSS/serverless stand-in to its managed upgrade.
- **Why OpenSSL instead of ACM Private CA or step-ca?** Fewer moving parts on a 1 GB host; `step-ca` is the production upgrade for automated issuance/rotation.
- **Why GOVERNANCE Object Lock?** It demonstrates WORM-style retention while still letting the operator teardown the lab with a documented governance bypass; production uses COMPLIANCE in a separate archive account.
- **Why one EC2 for everything?** 750 free instance-hours = one always-on micro. Consolidating the CA, mock appliance and agents is an explicit constraint-driven choice.

## What I would do with a production budget

1. Separate OOB, workload and log-archive accounts under Organizations; SCPs denying trail/GuardDuty/Security Hub/Config tampering; IAM Identity Center with MFA permission sets.
2. Private subnets with SSM interface endpoints, no public IPv4; a real PiKVM/JetKVM dialing outbound WireGuard/Headscale or AWS IoT Secure Tunneling with X.509 device certs.
3. `step-ca` for automated mTLS rotation, certificate expiry alarms, and revocation.
4. Organization CloudTrail to a COMPLIANCE Object Lock bucket with a CMK; GuardDuty, Security Hub, Config conformance packs.
5. Ship findings and session/mock audit logs to a SIEM, add paging, and turn the Sigma rules into scheduled log queries; add CloudTrail data events for the log bucket.

## Lessons learned

- **The no-inbound-ports property is an architecture property, not a firewall trick.** SSM Session Manager + a localhost-bound mTLS service gives you identity-based access, transport encryption and transcripts without exposing a listener. The security group with zero ingress rules is a backstop.
- **MFA-gated IAM policy details matter.** `BoolIfExists` is needed to deny when the `aws:MultiFactorAuthPresent` key is absent, not just false. Documenting how to get temporary credentials made the operator flow reproducible.
- **Cloud-init size limits are real.** A 16 KB user-data limit pushed me to gzip the multipart cloud-config and verify the rendered size locally — 5.5 KB compressed for five files plus runcmd.
- **Detection-in-two-places is worth it.** Writing EventBridge rules for the deployed account and Sigma rules for portability, then sharing pure classification logic with unit tests, made the rules easier to reason about and kept the deployed behavior honest.
- **Cost is a design input.** Naming the public IPv4 charge and the 750-hour allowance instead of claiming "free" keeps the architecture credible.
- **Reframing matters.** The most valuable version of the original idea was not "spoof presence" but "operate an out-of-band control plane and catch its abuse." Same hardware/cloud skills, a story I can tell in an interview without hedging.

## Repository map

`terraform/` foundation · `lab/` runtime bootstrap, mock PiKVM, PKI · `cdk/` detection stack · `detections/` Sigma + correlator · `scripts/attack/` own-account simulations · `tests/` 42 unit tests · `docs/` architecture, threat model, ADRs, runbook, cost, detections, evidence.
