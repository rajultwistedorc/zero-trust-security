#!/usr/bin/env bash
# check-compliance.sh — CIS AWS Foundations benchmark compliance checks
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="${ROOT}/reports"
REPORT_FILE="${REPORT_DIR}/compliance-$(date +%Y%m%d-%H%M%S).txt"
AWS_REGION="${AWS_REGION:-us-east-1}"

PASS=0
FAIL=0
WARN=0

mkdir -p "${REPORT_DIR}"

pass() { PASS=$((PASS + 1)); echo "[PASS] $*"; }
fail() { FAIL=$((FAIL + 1)); echo "[FAIL] $*"; }
warn() { WARN=$((WARN + 1)); echo "[WARN] $*"; }

log() { echo "[compliance] $*" >&2; }

# CIS 1.4 — Avoid root access keys
check_cis_1_4() {
  local keys
  keys=$(aws iam get-account-summary --query 'SummaryMap.AccountAccessKeysPresent' --output text 2>/dev/null || echo "1")
  if [[ "${keys}" == "0" ]]; then pass "CIS 1.4: No root access keys"; else fail "CIS 1.4: Root access keys present"; fi
}

# CIS 1.5 — MFA on root (manual verification hint)
check_cis_1_5() {
  warn "CIS 1.5: Verify MFA on root account manually in AWS Console"
}

# CIS 1.10 — Hardware MFA on root
check_cis_1_10() {
  warn "CIS 1.10: Verify hardware MFA on root manually"
}

# CIS 2.1 — CloudTrail enabled in all regions
check_cis_2_1() {
  local trails
  trails=$(aws cloudtrail describe-trails --query 'length(trailList)' --output text 2>/dev/null || echo "0")
  if [[ "${trails}" -gt 0 ]]; then
    local multi
    multi=$(aws cloudtrail describe-trails --query 'trailList[0].IsMultiRegionTrail' --output text 2>/dev/null)
    if [[ "${multi}" == "True" ]]; then pass "CIS 2.1: Multi-region CloudTrail enabled"; else fail "CIS 2.1: CloudTrail not multi-region"; fi
  else
    fail "CIS 2.1: No CloudTrail configured"
  fi
}

# CIS 2.2 — CloudTrail log validation
check_cis_2_2() {
  local validation
  validation=$(aws cloudtrail describe-trails --query 'trailList[0].LogFileValidationEnabled' --output text 2>/dev/null || echo "False")
  if [[ "${validation}" == "True" ]]; then pass "CIS 2.2: Log file validation enabled"; else fail "CIS 2.2: Log file validation disabled"; fi
}

# CIS 2.3 — S3 bucket not public for CloudTrail
check_cis_2_3() {
  local bucket
  bucket=$(aws cloudtrail describe-trails --query 'trailList[0].S3BucketName' --output text 2>/dev/null || echo "")
  if [[ -n "${bucket}" && "${bucket}" != "None" ]]; then
    local public
    public=$(aws s3api get-public-access-block --bucket "${bucket}" --query 'PublicAccessBlockConfiguration.BlockPublicAcls' --output text 2>/dev/null || echo "false")
    if [[ "${public}" == "True" ]]; then pass "CIS 2.3: CloudTrail bucket blocks public access"; else fail "CIS 2.3: CloudTrail bucket public access not blocked"; fi
  else
    warn "CIS 2.3: No CloudTrail bucket to check"
  fi
}

# CIS 3.1 — CloudWatch alarm for unauthorized API calls
check_cis_3_1() {
  local alarms
  alarms=$(aws cloudwatch describe-alarms --alarm-name-prefix "zero-trust" --query 'length(MetricAlarms)' --output text 2>/dev/null || echo "0")
  if [[ "${alarms}" -gt 0 ]]; then pass "CIS 3.1: Security CloudWatch alarms configured"; else warn "CIS 3.1: No security alarms found (deploy terraform first)"; fi
}

# CIS 4.1 — No security groups allow 0.0.0.0/0 on port 22
check_cis_4_1() {
  local open_ssh=0
  while IFS= read -r sg; do
    [[ -z "${sg}" ]] && continue
    local rules
    rules=$(aws ec2 describe-security-groups --group-ids "${sg}" \
      --query 'SecurityGroups[0].IpPermissions[?FromPort==`22`].IpRanges[?CidrIp==`0.0.0.0/0`]' --output text 2>/dev/null)
    if [[ -n "${rules}" ]]; then
      fail "CIS 4.1: SG ${sg} allows SSH from 0.0.0.0/0"
      open_ssh=$((open_ssh + 1))
    fi
  done < <(aws ec2 describe-security-groups --query 'SecurityGroups[].GroupId' --output text 2>/dev/null | tr '\t' '\n')
  if [[ "${open_ssh}" -eq 0 ]]; then pass "CIS 4.1: No SG allows SSH from 0.0.0.0/0"; fi
}

# CIS 4.3 — Default SG restricts all traffic
check_cis_4_3() {
  local default_sgs
  default_sgs=$(aws ec2 describe-security-groups --filters Name=group-name,Values=default --query 'SecurityGroups[].GroupId' --output text 2>/dev/null)
  for sg in ${default_sgs}; do
    local ingress egress
    ingress=$(aws ec2 describe-security-groups --group-ids "${sg}" --query 'length(SecurityGroups[0].IpPermissions)' --output text)
    egress=$(aws ec2 describe-security-groups --group-ids "${sg}" --query 'length(SecurityGroups[0].IpPermissionsEgress)' --output text)
    if [[ "${ingress}" == "0" ]]; then pass "CIS 4.3: Default SG ${sg} has no ingress"; else fail "CIS 4.3: Default SG ${sg} has ingress rules"; fi
  done
}

# GuardDuty enabled
check_guardduty() {
  local detectors
  detectors=$(aws guardduty list-detectors --query 'length(DetectorIds)' --output text 2>/dev/null || echo "0")
  if [[ "${detectors}" -gt 0 ]]; then pass "GuardDuty detector enabled"; else fail "GuardDuty not enabled"; fi
}

# Security Hub enabled
check_securityhub() {
  if aws securityhub describe-hub --region "${AWS_REGION}" &>/dev/null; then
    pass "Security Hub enabled"
  else
    fail "Security Hub not enabled"
  fi
}

# AWS Config recorder
check_config() {
  local recorders
  recorders=$(aws configservice describe-configuration-recorders --query 'length(ConfigurationRecorders)' --output text 2>/dev/null || echo "0")
  if [[ "${recorders}" -gt 0 ]]; then pass "AWS Config recorder configured"; else fail "AWS Config recorder missing"; fi
}

main() {
  log "Starting CIS benchmark compliance scan (region: ${AWS_REGION})"
  {
    echo "=== CIS AWS Foundations Compliance Report ==="
    echo "Date: $(date -u)"
    echo "Region: ${AWS_REGION}"
    echo ""
    check_cis_1_4
    check_cis_1_5
    check_cis_1_10
    check_cis_2_1
    check_cis_2_2
    check_cis_2_3
    check_cis_3_1
    check_cis_4_1
    check_cis_4_3
    check_guardduty
    check_securityhub
    check_config
    echo ""
    echo "=== Summary ==="
    echo "PASS: ${PASS}  FAIL: ${FAIL}  WARN: ${WARN}"
  } | tee "${REPORT_FILE}"

  log "Report: ${REPORT_FILE}"
  if [[ "${FAIL}" -gt 0 ]]; then exit 1; fi
}

main "$@"
