# Detection catalog

All event-driven detections consume CloudTrail management events delivered to the EventBridge default bus (free). `notify_finding` normalizes matched events into a finding; `login_anomaly` keeps its own baseline table; `compliance_scan` runs daily. Sigma rules in `detections/sigma/` mirror the same logic for SIEM portability.

Findings schema (DynamoDB `oob-lab-findings`):

| Field | Meaning |
|---|---|
| `finding_id` (PK) | UUID |
| `detected_at` (SK) | ISO-8601 UTC detection time |
| `detector_id` | Stable id such as `OOB-IAM-001` |
| `title`, `description`, `severity` | Human-readable summary (`MEDIUM`/`HIGH`/`CRITICAL`) |
| `mitre` | ATT&CK technique id where mapped |
| `event_name`, `event_source`, `event_time` | Originating CloudTrail event |
| `account`, `region`, `principal`, `source_ip`, `user_agent` | Normalized attribution |
| `event_json` | Truncated raw event detail (20 KB) for triage |
| `expires_at` | TTL, 90 days |

---

## OOB-AUTH-001 — Root account console login

- **Telemetry:** EventBridge `AWS Console Sign In via CloudTrail` with `detail.userIdentity.type = Root`.
- **Rule / handler:** `RuleRootConsoleLogin` → `notify_finding` (`ROOT_LOGIN_SPEC`).
- **Severity:** CRITICAL on `Success`, HIGH on `Failure`.
- **Sigma:** [`root_console_login.yml`](../detections/sigma/root_console_login.yml).
- **Test:** manual — sign in as root (only if MFA-protected) or use AWS's sample events. Root should not be used routinely.
- **Tuning:** none expected; treat every root login as an incident.

## OOB-AUTH-002 — Console login from a new source IP within a short window

- **Telemetry:** EventBridge `AWS Console Sign In via CloudTrail`, successful `ConsoleLogin`, any non-root principal.
- **Rule / handler:** `RuleConsoleLoginAnomaly` → `login_anomaly` (DynamoDB `oob-lab-login-baseline`, `WINDOW_SECONDS=3600`).
- **Logic:** store `username → {last_ip, last_seen_epoch}`. On a successful login, if the source IP differs from the stored IP and `0 ≤ Δt ≤ window`, emit `OOB-AUTH-002`; always update the baseline. Missing/corrupt baseline resets without alerting; failed logins are ignored.
- **Severity:** HIGH.
- **Sigma:** no direct equivalent (stateful correlation).
- **Test:** [`scripts/attack/06_console_login_anomaly.md`](../scripts/attack/06_console_login_anomaly.md) — two console logins from different networks within the window.
- **Limitations / tuning:** source-IP change is a heuristic, not geo-IP travel analysis. NAT/VPN egress changes cause false positives; extend to ASN/country lookup or rely on GuardDuty in production. Tune `WINDOW_SECONDS`.

## OOB-IAM-001 — IAM access key created

- **Telemetry:** `CreateAccessKey`.
- **Rule / handler:** `RuleIamAccessKeyOrLoginProfileCreated` → `notify_finding`.
- **Severity:** HIGH. **Sigma:** `iam_access_key_or_login_profile_created.yml`.
- **Test:** [`01_iam_access_key_created.sh`](../scripts/attack/01_iam_access_key_created.sh).
- **Tuning:** break-glass/automation that legitimately creates keys with change control.

## OOB-IAM-002 — Console login profile created or modified

- **Telemetry:** `CreateLoginProfile`, `UpdateLoginProfile`.
- **Rule / handler:** same rule → `notify_finding`. **Severity:** HIGH.
- **Sigma:** `iam_access_key_or_login_profile_created.yml`.
- **Test:** manual (`aws iam create-login-profile` for a disposable user, then delete it).

## OOB-IAM-003 — IAM policy attach/write (privilege escalation path)

- **Telemetry:** `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy`, `PutUserPolicy`, `PutRolePolicy`, `PutGroupPolicy`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`, `AddUserToGroup`, `UpdateAssumeRolePolicy`.
- **Rule / handler:** `RuleIamPrivilegeEscalationPolicyWrite` → `notify_finding`. **Severity:** HIGH.
- **Sigma:** `iam_privilege_escalation_policy_write.yml`.
- **Test:** [`02_iam_privesc_admin_attach.sh`](../scripts/attack/02_iam_privesc_admin_attach.sh).
- **Tuning:** IaC pipelines applying reviewed IAM changes are the main noise source; filter by principal or exclude a deployment role via the EventBridge pattern.

## OOB-LOG-001 — CloudTrail logging tampering

- **Telemetry:** `StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`.
- **Rule / handler:** `RuleCloudTrailTampering` → `notify_finding`. **Severity:** CRITICAL.
- **Sigma:** `cloudtrail_logging_tampering.yml`.
- **Test:** [`03_cloudtrail_tamper.sh`](../scripts/attack/03_cloudtrail_tamper.sh) (stops logging for ~5 s, restores in a trap).
- **Notes:** the `StopLogging` call itself is recorded and delivered before logging stops; events generated in the off window are not recorded — that is why the detection exists.

## OOB-SSM-001 — SSM Session Manager session started

- **Telemetry:** `StartSession`.
- **Rule / handler:** `RuleSsmSessionStarted` → `notify_finding`. **Severity:** MEDIUM.
- **Sigma:** `ssm_session_started.yml` (filters out the expected `oob-operator` principal; the deployed EventBridge rule alerts on all sessions for lab visibility).
- **Test:** [`05_ssm_session_started.sh`](../scripts/attack/05_ssm_session_started.sh).
- **Tuning:** learn expected operator principals/automation; in production alert only on unexpected principals or unusual hours.

## OOB-S3-001 — S3 bucket access controls modified

- **Telemetry:** `PutBucketPolicy`, `DeleteBucketPolicy`, `DeletePublicAccessBlock`, `PutBucketAcl`.
- **Rule / handler:** `RuleS3BucketAccessControlsModified` → `notify_finding`. **Severity:** HIGH.
- **Sigma:** `s3_bucket_access_controls_modified.yml`.
- **Test:** [`04_s3_public_access_block_deleted.sh`](../scripts/attack/04_s3_public_access_block_deleted.sh).
- **Tuning:** expected changes by data-engineering/security roles should be excluded by principal; the lab operator has no bucket-policy write permissions, so any hit is suspicious here.

## OOB-USB-001 — Unrecognized USB HID device followed by new outbound connection

- **Telemetry (lab):** synthetic events in `detections/correlation/sample_events.json` fed to `detections/correlation/hid_proxy_correlator.py`.
- **Telemetry (real):** Windows Security Event ID 6416 (or Sysmon) for USB device attach; Linux USBGuard/udev audit log; EDR network events, Zeek `conn.log`, or VPC Flow Logs for egress.
- **Logic:** unknown HID = `device_class == HID`, not explicitly allowlisted, and vendor ID not in the known-good set (`046d`, `413c`, `045e`, `17ef`, `03f0`). A `network_egress` event on the same host within 300 s after the attach produces `OOB-USB-001` (one finding per attachment, first matching egress).
- **Severity:** HIGH; MITRE T1200 (Hardware Additions).
- **Sigma:** `unrecognized_usb_hid_device.yml` (Windows 6416; HIDClass; allowlisted vendor descriptions).
- **Test:** `python3 scripts/attack/simulate_hid_proxy_event.py` → one finding (`1d6b:0104` attach followed 18 s later by egress to `203.0.113.50:443`; the earlier allowlisted Logitech device and its egress are ignored).
- **Limitations:** cloud EC2 cannot emit physical USB telemetry; this is a simulated detection pattern. A real deployment would deploy the correlator against a log pipeline (e.g., Lambda subscribed to CloudWatch Logs or a SIEM rule).

## OOB-CFG-001..004 — Scheduled compliance scan

Runs daily via `RuleDailyComplianceScan` → `compliance_scan` Lambda.

| Detector | Check | Severity |
|---|---|---|
| `OOB-CFG-001` | CloudTrail `GetTrailStatus(IsLogging) == true` | CRITICAL |
| `OOB-CFG-002` | S3 log bucket public access block has all four flags true | HIGH |
| `OOB-CFG-003` | No security group allows `0.0.0.0/0` or `::/0` to port 22, 3389, or all traffic | HIGH |
| `OOB-CFG-004` | Root account has MFA enabled (`iam:GetAccountSummary AccountMFAEnabled`) | HIGH |

- **Test:** manually disable a control (e.g., enable a temp SG rule on 22 from your IP — not `0.0.0.0/0` — or omit root MFA) and wait for the schedule, or invoke the function:
  ```bash
  aws lambda invoke --function-name oob-lab-compliance-scan --region us-east-1 /tmp/out.json && cat /tmp/out.json
  ```
- **Note:** daily scans send an SNS summary even when all controls pass (useful as a heartbeat, mildly noisy). Adjust the schedule or suppress the all-clear message in `compliance_scan/handler.py` if preferred.

---

## End-to-end verification checklist

After deployment run all scenarios, then confirm:

- [ ] `oob-lab-findings` contains `OOB-IAM-001`, `OOB-IAM-003`, `OOB-LOG-001`, `OOB-S3-001`, `OOB-SSM-001`, `OOB-AUTH-002` (and `OOB-AUTH-001` if root login tested).
- [ ] SNS email (if subscribed) received for each.
- [ ] `oob-lab-compliance-scan` invocation returns `{"findings": 0}` with healthy controls.
- [ ] `/aws/oob/ssm` log group and `ssm-sessions/` prefix contain your session transcript.
- [ ] `/aws/oob/lab-host` contains the mock PiKVM audit record for your `curl` calls (including the rejected non-allowlisted CN test if performed).
- [ ] `scripts/attack/simulate_hid_proxy_event.py` prints exactly one `OOB-USB-001` finding.

Capture the results as described in [evidence/README.md](evidence/README.md).
