# zero-trust-security — audit, compliance, rotation, and scanning
SHELL := /bin/bash
ROOT := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
KUBECTL ?= kubectl
AWS_REGION ?= us-east-1
export AWS_REGION

.PHONY: help audit compliance rotate scan report validate apply clean

help:
	@echo "Zero Trust Security Toolkit"
	@echo ""
	@echo "  make audit        Run IAM permissions audit (scripts/audit-iam.sh)"
	@echo "  make compliance   CIS benchmark compliance check"
	@echo "  make rotate       Rotate stale IAM access keys (DRY_RUN=true for preview)"
	@echo "  make scan         Validate Terraform + Kubernetes policies"
	@echo "  make report       Generate combined security report"
	@echo "  make validate     kubectl dry-run on all manifests"
	@echo "  make apply        Apply K8s policies (requires cluster access)"
	@echo "  make clean        Remove generated reports"

audit:
	@bash "$(ROOT)scripts/audit-iam.sh"

compliance:
	@bash "$(ROOT)scripts/check-compliance.sh"

rotate:
	@bash "$(ROOT)scripts/rotate-credentials.sh" $(if $(USER),--user $(USER),) $(if $(DRY_RUN),--dry-run,)

scan: validate
	@cd "$(ROOT)terraform" && terraform fmt -check -recursive && terraform init -backend=false && terraform validate
	@echo "Scan complete."

validate:
	@for f in kubernetes/*.yml policies/*.yml; do \
		echo "dry-run: $$f"; \
		$(KUBECTL) apply -f "$$f" --dry-run=client || exit 1; \
	done
	@echo "Manifest validation passed."

apply:
	@$(KUBECTL) apply -f "$(ROOT)policies/pod-security.yml"
	@$(KUBECTL) apply -f "$(ROOT)kubernetes/network-policies.yml"
	@$(KUBECTL) apply -f "$(ROOT)policies/image-policy.yml" 2>/dev/null || \
		echo "Note: Kyverno policies require Kyverno CRDs installed"
	@echo "Policies applied."

report:
	@mkdir -p "$(ROOT)reports"
	@echo "Generating combined security report..."
	@{
		echo "# Zero Trust Security Report"
		echo "Generated: $$(date -u)"
		echo ""
		echo "## IAM Audit"
		bash "$(ROOT)scripts/audit-iam.sh" 2>&1 || true
		echo ""
		echo "## Compliance"
		bash "$(ROOT)scripts/check-compliance.sh" 2>&1 || true
	} | tee "$(ROOT)reports/security-report-$$(date +%Y%m%d).md"
	@echo "Report: reports/security-report-$$(date +%Y%m%d).md"

clean:
	@rm -rf "$(ROOT)reports"
	@echo "Cleaned reports/"
