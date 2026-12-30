# Attack simulations (own account only)

Every script in this directory targets **lab resources in your own AWS account** and
cleans up after itself with `trap`. They exist to prove the detections fire and to give
the writeup real evidence. Do not point them at any other account or environment.

Prerequisites:

- `aws` CLI v2 authenticated to the lab account/region (default `us-east-1`).
- For scenario 5: the AWS Session Manager plugin installed locally.
- The CDK detection stack deployed (`cd cdk && cdk deploy`).
- Terraform outputs published to SSM (`/oob/lab/*`).

| # | Script | Action | Expected finding |
|---|--------|--------|------------------|
| 1 | `01_iam_access_key_created.sh` | Creates an IAM access key, then deletes it | `OOB-IAM-001` |
| 2 | `02_iam_privesc_admin_attach.sh` | Attaches AdministratorAccess to a test user, then detaches | `OOB-IAM-003` |
| 3 | `03_cloudtrail_tamper.sh` | Stops CloudTrail logging for ~5s, then restores it | `OOB-LOG-001` (CRITICAL) |
| 4 | `04_s3_public_access_block_deleted.sh` | Deletes the log bucket public access block, then restores it | `OOB-S3-001` |
| 5 | `05_ssm_session_started.sh` | Starts a port-forwarding SSM session for 20s | `OOB-SSM-001` |
| 6 | `06_console_login_anomaly.md` | Manual: two console logins from different networks | `OOB-AUTH-002` |
| 7 | `simulate_hid_proxy_event.py` | Local: synthetic unknown-HID + egress correlation | `OOB-USB-001` (correlator output) |

## Notes

- **Timing:** CloudTrail management events reach EventBridge within seconds to about a
  minute. Allow ~60s, then check the SNS email (if `ALERT_EMAIL` was set) or DynamoDB
  `oob-lab-findings` (see `docs/runbook.md` for queries).
- **Scenarios 3 and 4 temporarily weaken logging/access controls**, then restore them.
  Run them only while you are watching, and confirm the trap completed ("logging has been
  restored"). Scenario 3 stops logging for ~5s, so an event generated in that 5s gap
  would not be recorded — that is the point of the detection.
- **Scenario 5** needs the Session Manager plugin; the `timeout 20` kills the client after
  20 seconds and the session closes.
