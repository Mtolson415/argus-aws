# Local AWS playground — rootless Podman

A one-command local lab for experimenting with the AWS control plane and this repo's
detection stack **without an AWS account**. It uses **rootless Podman** (no Docker daemon,
no root), pins every image/tool version, and puts a browser GUI in front of everything.

What you get after `./install.sh`:

| Piece | URL | What it is |
|---|---|---|
| **Portal** (GUI landing page) | http://127.0.0.1:8088/ | Links to every console, credentials, envelope commands |
| **Floci Web Console** (GUI) | http://127.0.0.1:4500/ (or http://127.0.0.1:4566/_floci/ui) | Browser UI to inspect/manage emulated AWS resources |
| **DynamoDB Admin** (GUI) | http://127.0.0.1:8001/ | Table browser for `oob-lab-findings` / baseline tables |
| **Floci AWS API** | http://127.0.0.1:4566 | AWS-compatible endpoint (S3, DynamoDB, Lambda, IAM, SSM, CloudTrail, EventBridge, Budgets, …) |
| **Terraform foundation** | `terraform-local.sh apply` | Deploys `terraform/` against Floci (VPC, IAM, CloudTrail, S3 Object Lock, KMS, SSM, EC2 metadata, budget) |
| **CloudTrail→EventBridge bridge** | `bridge/cloudtrail_to_eventbridge.py` | Forwards Floci `LookupEvents` history to EventBridge so the CDK rules fire; adds synthetic console-login events |
| **Real Linux VMs** | `vms/up-vm.sh lab-ubuntu` | Cloud-init Ubuntu/Debian VMs on **rootless QEMU/KVM** (user-mode network, no admin/sudo) for security practice |

Everything binds to `127.0.0.1` only.

## Quick start

```bash
cd playground/podman
./install.sh --yes
```

`install.sh` is idempotent. It:

1. Resolves `PRIV_CMD` (default `admin`, falls back to `sudo`) and **only** uses it to install missing host OS packages. On this Fedora box everything needed was already installed, so no elevation was used.
2. Enables the user-level `podman.socket` and creates the `floci-net` podman network.
3. Installs user-level tools into `~/.local` / `~/.local/share/oob-lab`: `aws` CLI v2 (if missing), `terraform` (if missing), `sigma-cli`, `moto[server]`, `aws-cdk` (`$OOB_DATA_DIR/npm`).
4. Pulls pinned images from `images/images.txt`:
   - **core**: `floci/floci:2.7.0`, `floci/floci-ui:0.11.0`, `aaronshaf/dynamodb-admin:5.3.4`, `nginx:1.30.9-alpine`, `public.ecr.aws/lambda/python:3.12`
   - **`--extras`**: `localemu/localemu:1.4.0`, `motoserver/moto:5.2.7`
   - **`--soc`**: OpenSearch/Dashboards 2.19.9, Grafana 12.4.18, Loki 3.6.24 (pulled only, not wired)
5. Starts the stack (`up.sh`) and runs `verify.sh` (STS, S3, DynamoDB, SSM, SNS, EventBridge, CloudTrail, Lambda, all GUIs).
6. `--vms` additionally downloads the Linux cloud images (Ubuntu 24.04, Ubuntu 22.04, Debian 12) with vendor checksums verified.

Common invocations:

```bash
./install.sh --help
./install.sh --yes --vms            # include VM cloud images
./install.sh --yes --all            # + extras + soc images
./install.sh --dry-run              # show the plan only
./install.sh --images-only --yes    # only pull images
```

## Using it

```bash
source playground/podman/env.sh       # exports AWS_ENDPOINT_URL + test creds
aws sts get-caller-identity
aws s3 mb s3://demo-bucket
aws dynamodb create-table --table-name demo --attribute-definitions AttributeName=pk,AttributeType=S \
  --key-schema AttributeName=pk,KeyType=HASH --billing-mode PAY_PER_REQUEST
aws dynamodb list-tables
./gui.sh                              # open the portal/consoles in a browser (or print URLs)
./status.sh                           # containers, endpoints, VMs
./logs.sh floci                       # logs: floci | ui | ddb | portal (or any container name)
./verify.sh                           # full smoke test
./down.sh                             # stop/remove containers (keeps volume/images)
./purge.sh                            # remove containers, network, volume, images, data dir
```

`env.sh` exports: `AWS_ENDPOINT_URL=http://127.0.0.1:4566`, `AWS_REGION=us-east-1`,
`AWS_ACCESS_KEY_ID=123456789012` (Floci uses a 12-digit access key as the account ID),
`AWS_SECRET_ACCESS_KEY=test`, `AWS_EC2_METADATA_DISABLED=true`, and adds `$OOB_DATA_DIR/npm/bin`
to `PATH`.

## Rootless Podman specifics

Floci runs under rootless Podman with the settings from its docs (`docs/configuration/docker.md`):

- named network `floci-net` (rootless bridge gives no reachable IPs),
- podman socket mounted at `/var/run/docker.sock` so Floci can launch Lambda/EC2/UI containers via the Docker-compatible Podman API,
- `--security-opt label=disable` (SELinux `connectto` denial on the Podman socket otherwise breaks Lambda/UI),
- `FLOCI_SERVICES_LAMBDA_DOCKER_NETWORK=floci-net`, `FLOCI_HOSTNAME=oob-floci`, `FLOCI_DOCKER_HOST_OVERRIDE=oob-floci`,
- the Floci container **must** be named `oob-floci` (matching `FLOCI_HOSTNAME`) so spawned Lambda containers can resolve the Runtime API hostname.

**Verified in this workspace (rootless Podman 6.2.1, Fedora 45):**
- Floci API + S3 Object Lock + DynamoDB + SSM + IAM + KMS + CloudTrail history + EventBridge + Budgets
- Floci Web Console sidecar (`oob-floci-ui`, port 4500) and DynamoDB Admin + portal
- **Lambda invoke works** (a real `public.ecr.aws/lambda/python:3.12` container is launched through the rootless Podman socket and returns the handler result)
- Terraform foundation apply against Floci (see below)
- Rootless QEMU/KVM VM with cloud-init (see below)

**Known rootless limits (from Floci docs):**
- no nftables security-group packet enforcement; no EBS block-device attach (`FLOCI_SERVICES_EC2_VOLUME_BLOCK_DEVICES=false` semantics); no privileged systemd cloud-image EC2 guests
- no KMS session encryption / S3 or CloudWatch session logging for SSM Session Manager
- CloudTrail management events are recorded in `LookupEvents` and S3 trail files, but **only Secrets Manager writes reach the EventBridge bus automatically** — use the bridge below for the lab's CloudTrail rules
- console sign-in events are not produced by Floci — use the bridge's synthetic login events
- IAM policy enforcement is off by default in Floci; IAM allows/denies (including the `BoolIfExists` MFA deny) can be exercised by enabling Floci's enforcement mode in your own config (not wired by default)

## GUI

`./gui.sh` opens the portal. The three UIs:

1. **Portal** (`http://127.0.0.1:8088/`) — static page rendered with your configured ports/credentials; links to the consoles and shows copy-paste commands.
2. **Floci Web Console** (`http://127.0.0.1:4500/`) — started on demand by Floci as sidecar container `oob-floci-ui`; `up.sh` warms it up. First start takes a few seconds.
3. **DynamoDB Admin** (`http://127.0.0.1:8001/`) — pointed at Floci's DynamoDB over the `floci-net` network.

All are loopback-only and unauthenticated; do not expose them to untrusted networks.

## Terraform against Floci

```bash
./terraform-local.sh apply      # copies ../../terraform + lab/ to $OOB_DATA_DIR/terraform-local, adds the override, applies
./terraform-local.sh output
./terraform-local.sh destroy    # empties the log bucket (Object Lock versions) then destroys
```

`terraform/floci_override.tf` points every AWS service used by the lab at `http://127.0.0.1:4566`
and uses test credentials. It deliberately does **not** set `skip_requesting_account_id` so
the provider resolves the 12-digit account ID via STS for `aws_budgets_budget`.

Notes:
- The provider pin in `terraform/versions.tf` is `~> 5.60`; Floci's docs show `~> 6.0`, but the lab validates and applies with the resolved 5.x provider. Terraform 1.17.3 (or newer) is recommended.
- The lab's operator policy is a **customer-managed policy** (`aws_iam_policy` + attachment), avoiding the 2,048-byte inline user-policy limit that Floci enforces on the raw JSON.
- Floci's EC2 is metadata/container-level; it does not run the real Ubuntu cloud-init/SSM agent bootstrap for this lab's `lab_host`. Use `vms/` for real Linux instances.
- Terraform state lives only in `$OOB_DATA_DIR/terraform-local/terraform/terraform.tfstate`.

## CloudTrail → EventBridge bridge

```bash
source playground/podman/env.sh
python3 playground/podman/bridge/cloudtrail_to_eventbridge.py --once
python3 playground/podman/bridge/cloudtrail_to_eventbridge.py --watch --interval 10
# synthetic console sign-ins for the login-anomaly / root-login detectors:
python3 playground/podman/bridge/cloudtrail_to_eventbridge.py --console-login alice --ip 203.0.113.9
python3 playground/podman/bridge/cloudtrail_to_eventbridge.py --console-login bob --ip 198.51.100.4
python3 playground/podman/bridge/cloudtrail_to_eventbridge.py --root-login --outcome Success
```

- Polls `cloudtrail:LookupEvents`, wraps each record as an `AWS API Call via CloudTrail` entry on the default bus (source mapped from `eventSource`, e.g. `aws.iam`, `aws.s3`, `aws.ssm`, `aws.cloudtrail`), dedupes via a state file, and forwards oldest-first in batches of 10.
- `--dry-run` shows counts without calling `PutEvents`; `--reset-state` forgets forwarded event IDs.
- Unit tests: `tests/test_bridge.py`.

## Real Linux VMs (rootless QEMU/KVM, no admin/sudo)

```bash
./vms/download-vm-images.sh                 # all: ubuntu-2404, ubuntu-2204, debian-12 (checksum verified)
./vms/download-vm-images.sh ubuntu-2404     # or one image
./vms/up-vm.sh lab-ubuntu --image ubuntu-2404 --ssh-port 2222
./vms/ssh-vm.sh lab-ubuntu                  # shell as `lab` (passwordless sudo INSIDE the guest only)
./vms/ssh-vm.sh lab-ubuntu 'uname -a; sudo systemctl status auditd --no-pager'
./vms/ssh-vm.sh lab-ubuntu 'sudo poweroff'  # or: ./vms/vm-stop.sh lab-ubuntu
./vms/vm-list.sh
./vms/vm-destroy.sh lab-ubuntu --yes        # delete overlay + seed + key (base image kept)
```

- **No admin/sudo on the host**: QEMU runs in user mode, uses `/dev/kvm` directly (world-accessible on this box), and uses user-mode (SLIRP) networking with only `127.0.0.1:<ssh-port>` forwarded to the guest's SSH. No TAP devices, no libvirt, no bridge.
- Each VM is a qcow2 overlay on the pristine cloud image plus a `cloud-localds` NoCloud seed. The seed creates user `lab` with your generated SSH key, disables root/password SSH, installs `auditd`, `jq`, `curl`, and enables `auditd` on first boot.
- Base images are verified against the vendor's published checksums (`SHA256SUMS` / `SHA512SUMS`).
- `vm.conf` in each VM directory records image/port; console output is in `console.log`; a QEMU monitor socket is at `monitor.sock`.
- Never expose these VMs to untrusted networks; they are for defensive practice and detection experiments.

## Host elevation (`admin` vs `sudo`)

- `config.env` sets `PRIV_CMD=admin`. `lib/common.sh` uses `admin` if present and falls back to `sudo` with a warning if it is not (on this Fedora host only `sudo` exists).
- Elevation is used **only** in `install.sh` for missing Fedora packages (`dnf install -y ...`) and nothing else. `up.sh`, `vms/`, `terraform-local.sh`, the bridge and the GUIs are 100% user-level.
- To force a different prompt command: `PRIV_CMD=/path/to/admin ./install.sh`.

## Files

```
config.env.example          configuration template (copied to config.env by install.sh)
versions.lock               pinned image/tool versions
images/images.txt           profile|image list (core, extras, soc)
lib/common.sh               logging, config loading, podman socket/elevation helpers
install.sh                  idempotent installer (plan, packages, tools, images, start, verify)
up.sh down.sh status.sh logs.sh gui.sh verify.sh purge.sh
portal/index.html           static portal template
bridge/cloudtrail_to_eventbridge.py  CloudTrail history -> EventBridge + synthetic console logins
terraform-local.sh          Terraform wrapper for Floci
terraform/floci_override.tf provider endpoint override
vms/                        cloud image downloader + rootless QEMU/KVM VM lifecycle
tests/test_bridge.py        bridge unit tests
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| Floci Console not answering on 4500 | `./logs.sh floci`; first use pulls/starts `oob-floci-ui` (needs the podman socket + `--security-opt label=disable`). Wait or re-run `./up.sh`. |
| Lambda invoke returns `Runtime.ExitError` / `DockerUnavailableException` | Check `systemctl --user status podman.socket` and `podman logs oob-floci | grep -i lambda`. The Floci container name must equal `FLOCI_HOSTNAME` (`oob-floci`); don't rename the container. |
| DynamoDB Admin shows connection error | It talks to `http://oob-floci:4566` on `floci-net`; make sure both containers are on that network (`./status.sh`). |
| `terraform-local.sh apply` fails on Budgets | Ensure `zz_floci_override.tf` (copied automatically) is present and does not set `skip_requesting_account_id`; re-run. |
| VM doesn't finish cloud-init | Check `~/.local/share/oob-lab/vms/<name>/console.log`. First boot installs a few packages; needs outbound network via QEMU user-mode NAT. |
| `admin: command not found` | Expected on this workspace; the scripts fall back to `sudo` (only if a host package is missing). Nothing else needs elevation. |
| Leftover state / want a clean start | `./purge.sh` (removes containers, network, volume, images, `$OOB_DATA_DIR`), then `./install.sh --yes`. |
