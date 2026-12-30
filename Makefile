SHELL := /bin/bash

.PHONY: help test compile fmt tf-validate cdk-synth hid-sim teardown

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  %-14s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

test: ## Run unit tests (pip install -r cdk/requirements-dev.txt first)
	python3 -m pytest -q tests

compile: ## Byte-compile Python and syntax-check shell scripts
	python3 -m compileall -q lab detections cdk scripts tests
	for f in lab/bootstrap.sh lab/pki/gen-pki.sh lab/pki/issue-client.sh scripts/*.sh scripts/attack/*.sh; do bash -n "$$f" || exit 1; done

fmt: ## Format Terraform files
	terraform fmt -recursive terraform

tf-validate: ## Initialise (no backend) and validate Terraform
	cd terraform && terraform init -backend=false -input=false && terraform validate

cdk-synth: ## Synthesize the CDK detection stack to cdk/cdk.out
	cd cdk && CDK_OUTDIR=cdk.out python3 app.py

hid-sim: ## Run the synthetic USB HID proxy correlation
	python3 scripts/attack/simulate_hid_proxy_event.py

teardown: ## Destroy CDK stack, empty Object-Locked bucket, destroy Terraform
	./scripts/teardown.sh
