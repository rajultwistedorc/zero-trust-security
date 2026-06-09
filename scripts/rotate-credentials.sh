#!/usr/bin/env bash
# rotate-credentials.sh — automated IAM access key rotation with grace period
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GRACE_PERIOD_HOURS="${GRACE_PERIOD_HOURS:-24}"
DRY_RUN="${DRY_RUN:-false}"
MAX_KEY_AGE_DAYS="${MAX_KEY_AGE_DAYS:-90}"
REPORT_DIR="${ROOT}/reports"

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Rotate IAM user access keys older than MAX_KEY_AGE_DAYS.

Options:
  --user NAME       Rotate keys for a specific IAM user only
  --dry-run         Show actions without making changes
  --max-age DAYS    Key age threshold (default: 90)
  --grace HOURS     Hours before deleting old key (default: 24)

Environment:
  AWS_REGION        AWS region (default: us-east-1)
EOF
}

log() { echo "[rotate] $(date -u +%H:%M:%S) $*"; }

TARGET_USER=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) TARGET_USER="$2"; shift 2 ;;
    --dry-run) DRY_RUN=true; shift ;;
    --max-age) MAX_KEY_AGE_DAYS="$2"; shift 2 ;;
    --grace) GRACE_PERIOD_HOURS="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

mkdir -p "${REPORT_DIR}"
ROTATION_LOG="${REPORT_DIR}/rotation-$(date +%Y%m%d-%H%M%S).log"

key_age_days() {
  local create_date="$1"
  local create_epoch now_epoch
  create_epoch=$(date -d "${create_date}" +%s 2>/dev/null || date -j -f "%Y-%m-%dT%H:%M:%SZ" "${create_date}" +%s)
  now_epoch=$(date +%s)
  echo $(( (now_epoch - create_epoch) / 86400 ))
}

rotate_user_keys() {
  local user="$1"
  log "Checking user: ${user}"

  local keys_json
  keys_json=$(aws iam list-access-keys --user-name "${user}" --output json)
  local key_count
  key_count=$(echo "${keys_json}" | jq '.AccessKeyMetadata | length')

  if [[ "${key_count}" -eq 0 ]]; then
    log "  No access keys for ${user}"
    return 0
  fi

  echo "${keys_json}" | jq -c '.AccessKeyMetadata[]' | while read -r key; do
    local key_id status create_date age
    key_id=$(echo "${key}" | jq -r '.AccessKeyId')
    status=$(echo "${key}" | jq -r '.Status')
    create_date=$(echo "${key}" | jq -r '.CreateDate')
    age=$(key_age_days "${create_date}")

    if [[ "${status}" != "Active" ]]; then
      log "  Skipping inactive key ${key_id}"
      continue
    fi

    if [[ "${age}" -lt "${MAX_KEY_AGE_DAYS}" ]]; then
      log "  Key ${key_id} is ${age} days old (threshold: ${MAX_KEY_AGE_DAYS}) — OK"
      continue
    fi

    log "  Key ${key_id} is ${age} days old — rotating"

    if [[ "${DRY_RUN}" == "true" ]]; then
      log "  [DRY-RUN] Would create new key and schedule deletion of ${key_id}"
      continue
    fi

    if [[ "${key_count}" -ge 2 ]]; then
      log "  ERROR: User ${user} already has 2 keys; manual intervention required"
      continue
    fi

    local new_key
    new_key=$(aws iam create-access-key --user-name "${user}" --output json)
    local new_key_id
    new_key_id=$(echo "${new_key}" | jq -r '.AccessKey.AccessKeyId')
    log "  Created new key ${new_key_id} for ${user}"

    # Store encrypted secret reference (never log secret)
    echo "${user},${new_key_id},$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "${ROTATION_LOG}"

    log "  Scheduling deletion of ${key_id} in ${GRACE_PERIOD_HOURS}h"
    (
      sleep $((GRACE_PERIOD_HOURS * 3600))
      aws iam delete-access-key --user-name "${user}" --access-key-id "${key_id}"
      log "  Deleted old key ${key_id} for ${user}"
    ) &
  done
}

main() {
  log "Credential rotation started (max_age=${MAX_KEY_AGE_DAYS}d, grace=${GRACE_PERIOD_HOURS}h, dry_run=${DRY_RUN})"

  if ! command -v aws &>/dev/null || ! command -v jq &>/dev/null; then
    log "ERROR: aws CLI and jq required"
    exit 1
  fi

  if [[ -n "${TARGET_USER}" ]]; then
    rotate_user_keys "${TARGET_USER}"
  else
    aws iam list-users --query 'Users[].UserName' --output text | tr '\t' '\n' | while read -r user; do
      [[ -n "${user}" ]] && rotate_user_keys "${user}"
    done
  fi

  log "Rotation complete. Log: ${ROTATION_LOG}"
}

main "$@"
