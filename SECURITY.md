# Security & Authorized Use

## Scope

`aws-oob-detection-lab` is a **defensive security lab** that you deploy into **your own AWS account**.
It contains no tooling for accessing, spoofing, or evading systems you do not own or operate.

The attack simulations under `scripts/attack/` are intentionally limited to:

- creating and removing IAM artifacts in your own account,
- toggling your own lab CloudTrail logging and S3 public-access settings (and restoring them),
- starting an SSM session to your own lab instance,
- generating synthetic HID/network telemetry for the correlation exercise.

Do not run them against any account, system, or employer environment you are not explicitly authorized
to test. AWS's [Acceptable Use Policy](https://aws.amazon.com/aup/) applies.

## Secrets

- Terraform state can contain the generated break-glass password and is git-ignored.
- Never commit client certificates/keys (`*.crt`, `*.key`, `*.pem`), AWS credentials, or captured evidence
  that contains account IDs you do not want public.

## Reporting

This is a personal portfolio lab, not a production service. If you find a defect in the lab design or
IaC, open an issue or contact Michael A. Tolson through GitHub (`@Mtolson415`).
