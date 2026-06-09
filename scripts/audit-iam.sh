#!/usr/bin/env bash
# audit-iam.sh — IAM permissions audit for zero-trust posture
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="${ROOT}/reports"
REPORT_FILE="${REPORT_DIR}/iam-audit-$(date +%Y%m%d-%H%M%S).json"
AWS_REGION="${AWS_REGION:-us-east-1}"

mkdir -p "${REPORT_DIR}"

log() { echo "[audit-iam] $*"; }

require_aws() {
  if ! command -v aws &>/dev/null; then
    log "ERROR: aws CLI required"
    exit 1
  fi
  aws sts get-caller-identity --region "${AWS_REGION}" >/dev/null
}

check_root_access_keys() {
  log "Checking root account access keys..."
  local keys
  keys=$(aws iam get-account-summary --query 'SummaryMap.AccountAccessKeysPresent' --output text 2>/dev/null || echo "unknown")
  if [[ "${keys}" == "1" ]]; then
    echo "CRITICAL: Root account has active access keys"
    return 1
  fi
  echo "OK: No root access keys detected"
}

check_mfa_coverage() {
  log "Checking MFA coverage for console users..."
  local users_without_mfa=0
  while IFS= read -r user; do
    [[ -z "${user}" ]] && continue
    local mfa_count
    mfa_count=$(aws iam list-mfa-devices --user-name "${user}" --query 'length(MFADevices)' --output text)
    if [[ "${mfa_count}" == "0" ]]; then
      echo "WARN: User ${user} has no MFA device"
      users_without_mfa=$((users_without_mfa + 1))
    fi
  done < <(aws iam list-users --query 'Users[].UserName' --output text | tr '\t' '\n')
  echo "Users without MFA: ${users_without_mfa}"
}

check_overprivileged_policies() {
  log "Scanning for AdministratorAccess attachments..."
  local count=0
  while IFS= read -r arn; do
    [[ -z "${arn}" ]] && continue
    echo "WARN: AdministratorAccess on ${arn}"
    count=$((count + 1))
  done < <(aws iam list_entities_for_policy \
    --policy-arn arn:aws:iam::aws:policy/AdministratorAccess \
    --query 'PolicyRoles[].RoleName' --output text 2>/dev/null | tr '\t' '\n')
  echo "Admin policy attachments: ${count}"
}

check_unused_credentials() {
  log "Finding credentials unused > 90 days..."
  local cutoff
  cutoff=$(date -u -d '90 days ago' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-90d +%Y-%m-%dT%H:%M:%SZ)
  aws iam generate-credential-report >/dev/null 2>&1 || true
  sleep 2
  aws iam get-credential-report --output text 2>/dev/null | tail -n +2 | while IFS=, read -r user _ _ _ passkey _ _ access1 access2 _; do
    if [[ "${access1}" != "N/A" && "${access1}" < "${cutoff}" && "${access2}" == "false" ]]; then
      echo "WARN: Stale access key for ${user} (last used ${access1})"
    fi
  done
}

generate_report() {
  local findings=0
  {
    echo "{"
    echo "  \"timestamp\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
    echo "  \"account\": \"$(aws sts get-caller-identity --query Account --output text)\","
    echo "  \"region\": \"${AWS_REGION}\","
    echo "  \"checks\": ["
    check_root_access_keys || findings=$((findings + 1))
    check_mfa_coverage
    check_overprivileged_policies
    check_unused_credentials
    echo "  ],"
    echo "  \"critical_findings\": ${findings}"
    echo "}"
  } | tee "${REPORT_FILE}"
  log "Report written to ${REPORT_FILE}"
  return "${findings}"
}

main() {
  require_aws
  generate_report
}

main "$@"
