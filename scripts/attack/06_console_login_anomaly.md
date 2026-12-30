# Scenario 6 — Console login anomaly (manual)

This scenario needs two console logins from **different source IPs** within the
detector window (default 3600 seconds), using an IAM user you control (do not use root).

1. Enable console access for the lab operator (or a disposable IAM user you create
   with console access and MFA) and sign in to the AWS console from your normal network.
   This creates the baseline (`last_ip`, `last_seen_epoch`) in the `oob-lab-login-baseline`
   DynamoDB table.
2. Within the window, sign in as the same user from a different network — for example
   your phone hotspot or a VPN — ideally in a different region.
3. Expected finding: **OOB-AUTH-002** — "Console login from a new source IP within a
   short window (impossible-travel proxy)".

## Root login (optional)

Signing in as the root user triggers **OOB-AUTH-001** (CRITICAL) through the
`RuleRootConsoleLogin` rule. Only do this if root is already MFA-protected and you can
sign out immediately; root logins are intentionally noisy.

## Limitations

A source-IP change within the window is a proxy, not proof of travel. Production AWS
uses GuardDuty's threat-intelligence-backed impossible-travel finding. This lab shows
the detection pattern without a paid feed.
