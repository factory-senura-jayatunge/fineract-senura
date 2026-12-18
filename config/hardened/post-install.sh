#!/usr/bin/env bash
#
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements. See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership. The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License. You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied. See the License for the
# specific language governing permissions and limitations
# under the License.
#

# Applies the hardened account and audit settings to one Fineract tenant through the REST API.
# Safe to run repeatedly: it only changes what differs from the baseline and reports each change.
#
#   bash post-install.sh           apply the baseline
#   bash post-install.sh --check   report differences only, change nothing (exit 3 when something differs)
#
# Steps, in order:
#   1. Authenticate; create a named administrator (FINERACT_NEW_ADMIN_*) and continue as that account.
#   2. Global configuration max-login-retry-attempts: enabled, FINERACT_LOCKOUT_MAX_ATTEMPTS (5).
#   3. Delete the seeded accounts listed in FINERACT_SEEDED_USERS_TO_DELETE (mifos,interopUser).
#   4. Replace the seeded "system" account password with a random one if the demo password still works.
#   5. Per-user login lockout (isLoginRetriesEnabled) for every account except "system" and
#      FINERACT_LOCKOUT_EXEMPT_USERS.
#   6. Audit trail retention: purge-processed-commands-older-than-days = FINERACT_AUDIT_RETENTION_DAYS
#      (400) and the "Purge Processed Commands" job active only if FINERACT_AUDIT_PURGE_ENABLED=true.
#   7. force-password-reset-on-first-login: enabled.
#   8. force-password-reset-days: enabled, FINERACT_PASSWORD_MAX_AGE_DAYS (90). Applied last because it
#      can force the acting account to renew an old password.
#
# Credentials are read from files, passed to curl through a private config file and never printed,
# placed on a command line or written anywhere else.
#
# Environment:
#   FINERACT_URL                      https:// base URL including the context path, for example
#                                     https://fineract.example.com/fineract-provider
#   FINERACT_TENANT                   tenant identifier (default: default)
#   FINERACT_CA_CERT                  CA bundle to verify the server certificate (default: system store)
#   FINERACT_ADMIN_USERNAME           account used to sign in (on a fresh install: mifos)
#   FINERACT_ADMIN_PASSWORD_FILE      file holding that account's password
#   FINERACT_NEW_ADMIN_USERNAME       named administrator to create and continue as
#   FINERACT_NEW_ADMIN_PASSWORD_FILE  file holding its password (12-50 characters, upper and lower case,
#                                     digit and special character, no repeated character in a row)
#   FINERACT_NEW_ADMIN_EMAIL          its e-mail address (needed only when it is created)
#   FINERACT_NEW_ADMIN_FIRSTNAME, FINERACT_NEW_ADMIN_LASTNAME, FINERACT_NEW_ADMIN_ROLE (Super user)
#   FINERACT_LOCKOUT_MAX_ATTEMPTS, FINERACT_LOCKOUT_EXEMPT_USERS, FINERACT_SEEDED_USERS_TO_DELETE,
#   FINERACT_PASSWORD_MAX_AGE_DAYS, FINERACT_AUDIT_RETENTION_DAYS, FINERACT_AUDIT_PURGE_ENABLED
#   FINERACT_POST_INSTALL_REPORT      optional path for a JSON report of changes, drift and notes

set -euo pipefail
umask 077

MODE=apply
case ${1:-} in
    "") ;;
    --check) MODE=check ;;
    -h | --help)
        sed -n '/^# Applies/,/^# *FINERACT_POST_INSTALL_REPORT/p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *)
        echo "usage: $0 [--check]" >&2
        exit 64
        ;;
esac

die() {
    printf 'post-install: ERROR: %s\n' "$*" >&2
    exit 1
}
log() {
    printf 'post-install: %s\n' "$*"
}

for cmd in curl jq base64 head tr; do
    command -v "$cmd" > /dev/null || die "$cmd is required"
done

FINERACT_URL=${FINERACT_URL:-}
[[ $FINERACT_URL == https://* ]] || die "FINERACT_URL must be the https:// base URL, for example https://fineract.example.com/fineract-provider"
FINERACT_URL=${FINERACT_URL%/}
TENANT=${FINERACT_TENANT:-default}
ADMIN_USERNAME=${FINERACT_ADMIN_USERNAME:-}
ADMIN_PASSWORD_FILE=${FINERACT_ADMIN_PASSWORD_FILE:-}
NEW_ADMIN_USERNAME=${FINERACT_NEW_ADMIN_USERNAME:-}
NEW_ADMIN_PASSWORD_FILE=${FINERACT_NEW_ADMIN_PASSWORD_FILE:-}
NEW_ADMIN_EMAIL=${FINERACT_NEW_ADMIN_EMAIL:-}
NEW_ADMIN_FIRSTNAME=${FINERACT_NEW_ADMIN_FIRSTNAME:-Platform}
NEW_ADMIN_LASTNAME=${FINERACT_NEW_ADMIN_LASTNAME:-Administrator}
NEW_ADMIN_ROLE=${FINERACT_NEW_ADMIN_ROLE:-Super user}
LOCKOUT_ATTEMPTS=${FINERACT_LOCKOUT_MAX_ATTEMPTS:-5}
LOCKOUT_EXEMPT=${FINERACT_LOCKOUT_EXEMPT_USERS:-}
SEEDED_USERS=${FINERACT_SEEDED_USERS_TO_DELETE:-mifos,interopUser}
PASSWORD_MAX_AGE_DAYS=${FINERACT_PASSWORD_MAX_AGE_DAYS:-90}
AUDIT_RETENTION_DAYS=${FINERACT_AUDIT_RETENTION_DAYS:-400}
AUDIT_PURGE_ENABLED=${FINERACT_AUDIT_PURGE_ENABLED:-false}
SYSTEM_USERNAME=system
SEEDED_DEMO_PASSWORD=password
PURGE_JOB_NAME="Purge Processed Commands"

for setting in LOCKOUT_ATTEMPTS PASSWORD_MAX_AGE_DAYS AUDIT_RETENTION_DAYS; do
    [[ ${!setting} =~ ^[1-9][0-9]*$ ]] || die "$setting must be a positive whole number"
done
[[ $AUDIT_PURGE_ENABLED == true || $AUDIT_PURGE_ENABLED == false ]] || die "FINERACT_AUDIT_PURGE_ENABLED must be true or false"
[[ -n $ADMIN_USERNAME ]] || die "FINERACT_ADMIN_USERNAME is not set"
[[ -r $ADMIN_PASSWORD_FILE ]] || die "FINERACT_ADMIN_PASSWORD_FILE is not set or not readable"
if [[ -n $NEW_ADMIN_USERNAME ]]; then
    [[ -r $NEW_ADMIN_PASSWORD_FILE ]] || die "FINERACT_NEW_ADMIN_PASSWORD_FILE is not set or not readable"
fi
IFS=, read -r -a SEEDED <<< "$SEEDED_USERS"
IFS=, read -r -a EXEMPT <<< "$LOCKOUT_EXEMPT"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
RESPONSE=$WORK/response.json
BODY=$WORK/body.json

CURL=(curl --silent --show-error --proto "=https" --tlsv1.2 --max-time 60
    -H "Fineract-Platform-TenantId: $TENANT" -H "Accept: application/json" -H "Content-Type: application/json")
if [[ -n ${FINERACT_CA_CERT:-} ]]; then
    CURL+=(--cacert "$FINERACT_CA_CERT")
fi

CHANGES=()
DRIFT=()
NOTES=()
changed() {
    CHANGES+=("$1")
    log "changed: $1"
}
ok() {
    log "ok: $1"
}
drift() {
    DRIFT+=("$1")
    log "differs: $1"
}
note() {
    NOTES+=("$1")
    log "note: $1"
}

# write_auth CONFIG_FILE USERNAME PASSWORD_FILE
write_auth() {
    local token
    token=$({
        printf '%s:' "$2"
        tr -d '\r\n' < "$3"
    } | base64 | tr -d '\n')
    printf 'header = "Authorization: Basic %s"\n' "$token" > "$1"
}

# api METHOD PATH AUTH_CONFIG [BODY_FILE]: sets STATUS and leaves the response body in $RESPONSE
api() {
    local args=("${CURL[@]}" -X "$1" -K "$3" -o "$RESPONSE" -w '%{http_code}')
    if [[ -n ${4:-} ]]; then
        args+=(--data-binary "@$4")
    fi
    : > "$RESPONSE"
    STATUS=$("${args[@]}" "$FINERACT_URL/api/v1/$2") || STATUS=000
}

# Error text without echoing parameter values, which can include submitted passwords.
api_error() {
    jq -r '[.defaultUserMessage // .developerMessage // empty]
        + [.errors[]? | "\(.parameterName // "-"): \(.defaultUserMessage // .developerMessage // "")"] | join("; ")' \
        "$RESPONSE" 2> /dev/null | cut -c1-400
}

require_ok() {
    [[ $STATUS == 2* ]] || die "$1 failed (HTTP $STATUS): $(api_error)"
}

user_id() {
    jq -r --arg u "$1" 'first(.[] | select(.username == $u) | .id) // empty' "$WORK/users.json"
}

in_list() {
    local needle=$1 item
    shift
    for item in "$@"; do
        [[ $item == "$needle" ]] && return 0
    done
    return 1
}

load_users() {
    api GET users "$ACTING_AUTH"
    require_ok "listing users"
    cp "$RESPONSE" "$WORK/users.json"
}

# ensure_config NAME ENABLED [VALUE]: an empty ENABLED or VALUE means "leave as is"
ensure_config() {
    local name=$1 enabled=$2 value=${3:-} current_enabled current_value description
    api GET "configurations/name/$name" "$ACTING_AUTH"
    require_ok "reading global configuration $name"
    current_enabled=$(jq -r '.enabled' "$RESPONSE")
    current_value=$(jq -r '.value // empty' "$RESPONSE")
    description="global configuration $name${enabled:+ enabled=$enabled}${value:+ value=$value}"
    if [[ (-z $enabled || $current_enabled == "$enabled") && (-z $value || $current_value == "$value") ]]; then
        ok "$description"
        return
    fi
    if [[ $MODE == check ]]; then
        drift "$description (currently enabled=$current_enabled value=${current_value:-none})"
        return
    fi
    jq -n --arg e "$enabled" --arg v "$value" \
        '(if $e == "" then {} else {enabled: ($e == "true")} end) + (if $v == "" then {} else {value: ($v | tonumber)} end)' > "$BODY"
    api PUT "configurations/name/$name" "$ACTING_AUTH" "$BODY"
    require_ok "updating global configuration $name"
    changed "$description"
}

# --- 1. Authenticate and switch to the named administrator ---
ACTING_AUTH=$WORK/admin.auth
ACTING_USER=$ADMIN_USERNAME
write_auth "$ACTING_AUTH" "$ADMIN_USERNAME" "$ADMIN_PASSWORD_FILE"
NEW_AUTH=$WORK/new-admin.auth
if [[ -n $NEW_ADMIN_USERNAME ]]; then
    write_auth "$NEW_AUTH" "$NEW_ADMIN_USERNAME" "$NEW_ADMIN_PASSWORD_FILE"
fi

api GET users "$ACTING_AUTH"
if [[ $STATUS == 401 && -n $NEW_ADMIN_USERNAME && $NEW_ADMIN_USERNAME != "$ADMIN_USERNAME" ]]; then
    # On a re-run the seeded setup account is already gone; continue as the named administrator.
    api GET users "$NEW_AUTH"
    if [[ $STATUS == 2* ]]; then
        log "$ADMIN_USERNAME no longer signs in; continuing as $NEW_ADMIN_USERNAME"
        ACTING_AUTH=$NEW_AUTH
        ACTING_USER=$NEW_ADMIN_USERNAME
    fi
fi
[[ $STATUS != 401 ]] || die "sign-in failed for $ACTING_USER"
require_ok "listing users as $ACTING_USER"
cp "$RESPONSE" "$WORK/users.json"
log "signed in as $ACTING_USER (tenant $TENANT, mode $MODE)"

if [[ -n $NEW_ADMIN_USERNAME && $ACTING_USER != "$NEW_ADMIN_USERNAME" ]]; then
    if [[ -z $(user_id "$NEW_ADMIN_USERNAME") ]]; then
        if [[ $MODE == check ]]; then
            drift "named administrator $NEW_ADMIN_USERNAME does not exist"
        else
            [[ -n $NEW_ADMIN_EMAIL ]] || die "FINERACT_NEW_ADMIN_EMAIL is required to create $NEW_ADMIN_USERNAME"
            api GET roles "$ACTING_AUTH"
            require_ok "listing roles"
            role_id=$(jq -r --arg r "$NEW_ADMIN_ROLE" 'first(.[] | select(.name == $r) | .id) // empty' "$RESPONSE")
            [[ -n $role_id ]] || die "role '$NEW_ADMIN_ROLE' not found"
            api GET offices "$ACTING_AUTH"
            require_ok "listing offices"
            office_id=$(jq -r 'first(.[] | select(.hierarchy == ".") | .id) // empty' "$RESPONSE")
            [[ -n $office_id ]] || die "head office not found"
            jq -n --rawfile pw "$NEW_ADMIN_PASSWORD_FILE" --arg u "$NEW_ADMIN_USERNAME" --arg f "$NEW_ADMIN_FIRSTNAME" \
                --arg l "$NEW_ADMIN_LASTNAME" --arg e "$NEW_ADMIN_EMAIL" --argjson o "$office_id" --argjson r "$role_id" \
                '($pw | sub("[\r\n]+$"; "")) as $p | {username: $u, firstname: $f, lastname: $l, email: $e, officeId: $o,
                  roles: [$r], password: $p, repeatPassword: $p, sendPasswordToEmail: false, passwordNeverExpires: false,
                  isLoginRetriesEnabled: true}' > "$BODY"
            api POST users "$ACTING_AUTH" "$BODY"
            rm -f "$BODY"
            require_ok "creating administrator $NEW_ADMIN_USERNAME"
            changed "created named administrator $NEW_ADMIN_USERNAME (role $NEW_ADMIN_ROLE)"
        fi
    fi
    if [[ $MODE == apply || -n $(user_id "$NEW_ADMIN_USERNAME") ]]; then
        api GET users "$NEW_AUTH"
        [[ $STATUS == 2* ]] || die "cannot continue as $NEW_ADMIN_USERNAME (HTTP $STATUS): $(api_error)"
        ACTING_AUTH=$NEW_AUTH
        ACTING_USER=$NEW_ADMIN_USERNAME
        cp "$RESPONSE" "$WORK/users.json"
        log "continuing as $ACTING_USER"
    fi
fi
if [[ $MODE == apply ]] && in_list "$ACTING_USER" "${SEEDED[@]}"; then
    die "signed in as seeded account $ACTING_USER, which this script deletes; set FINERACT_NEW_ADMIN_USERNAME, FINERACT_NEW_ADMIN_PASSWORD_FILE and FINERACT_NEW_ADMIN_EMAIL"
fi

# --- 2. Global login lockout ---
ensure_config max-login-retry-attempts true "$LOCKOUT_ATTEMPTS"

# --- 3. Seeded accounts ---
for username in "${SEEDED[@]}"; do
    [[ -n $username ]] || continue
    id=$(user_id "$username")
    if [[ -z $id ]]; then
        ok "seeded account $username is not present"
    elif [[ $MODE == check ]]; then
        drift "seeded account $username still exists"
    else
        api DELETE "users/$id" "$ACTING_AUTH"
        require_ok "deleting seeded account $username"
        changed "deleted seeded account $username"
    fi
done
[[ $MODE == check ]] || load_users

# --- 4. Seeded system account password ---
if [[ -n $(user_id "$SYSTEM_USERNAME") ]]; then
    printf '%s' "$SEEDED_DEMO_PASSWORD" > "$WORK/demo-password"
    write_auth "$WORK/system.auth" "$SYSTEM_USERNAME" "$WORK/demo-password"
    api GET offices "$WORK/system.auth"
    case $STATUS in
        401) ok "account $SYSTEM_USERNAME does not accept the demo password" ;;
        2* | 403)
            if [[ $MODE == check ]]; then
                drift "account $SYSTEM_USERNAME still accepts the demo password"
            else
                random_password="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)aA1!"
                printf '%s' "$random_password" > "$WORK/system-password"
                unset random_password
                jq -n --rawfile p "$WORK/system-password" '{password: $p, repeatPassword: $p}' > "$BODY"
                rm -f "$WORK/system-password"
                api PUT "users/$(user_id "$SYSTEM_USERNAME")" "$ACTING_AUTH" "$BODY"
                rm -f "$BODY"
                require_ok "replacing the $SYSTEM_USERNAME password"
                changed "replaced the demo password of account $SYSTEM_USERNAME with a random one that is not kept"
            fi
            ;;
        *) die "checking the $SYSTEM_USERNAME account failed (HTTP $STATUS)" ;;
    esac
fi

# --- 5. Per-user login lockout ---
while read -r id username; do
    if [[ $username == "$SYSTEM_USERNAME" ]]; then
        continue
    fi
    if in_list "$username" "${EXEMPT[@]}"; then
        note "login lockout left unchanged for exempt account $username"
        continue
    fi
    if [[ $MODE == check ]]; then
        continue
    fi
    jq -n '{isLoginRetriesEnabled: true}' > "$BODY"
    api PUT "users/$id" "$ACTING_AUTH" "$BODY"
    require_ok "enabling login lockout for $username"
    if jq -e '(.changes // {}) | has("isLoginRetriesEnabled")' "$RESPONSE" > /dev/null; then
        changed "enabled login lockout for account $username"
    else
        ok "login lockout enabled for account $username"
    fi
done < <(jq -r '.[] | "\(.id) \(.username)"' "$WORK/users.json")
if [[ $MODE == check ]]; then
    note "the API does not report the per-user lockout flag; run without --check to enforce it"
fi
never_expire=$(jq -r '[.[] | select(.passwordNeverExpires == true) | .username] | join(", ")' "$WORK/users.json")
if [[ -n $never_expire ]]; then
    note "passwords never expire for: $never_expire (review whether these are service accounts)"
fi

# --- 6. Audit trail retention ---
ensure_config purge-processed-commands-older-than-days "" "$AUDIT_RETENTION_DAYS"
api GET jobs "$ACTING_AUTH"
require_ok "listing scheduler jobs"
job=$(jq -c --arg n "$PURGE_JOB_NAME" 'first(.[] | select(.displayName == $n)) // empty' "$RESPONSE")
if [[ -z $job ]]; then
    note "scheduler job '$PURGE_JOB_NAME' not found"
else
    job_id=$(jq -r '.jobId' <<< "$job")
    job_active=$(jq -r '.active' <<< "$job")
    if [[ $job_active == "$AUDIT_PURGE_ENABLED" ]]; then
        ok "scheduler job '$PURGE_JOB_NAME' active=$job_active"
    elif [[ $MODE == check ]]; then
        drift "scheduler job '$PURGE_JOB_NAME' active=$job_active (expected $AUDIT_PURGE_ENABLED)"
    else
        jq -n --argjson a "$AUDIT_PURGE_ENABLED" '{active: $a}' > "$BODY"
        api PUT "jobs/$job_id" "$ACTING_AUTH" "$BODY"
        require_ok "updating scheduler job '$PURGE_JOB_NAME'"
        changed "scheduler job '$PURGE_JOB_NAME' active=$AUDIT_PURGE_ENABLED"
    fi
fi

# --- 7 and 8. Password reset on first login and password expiry ---
ensure_config force-password-reset-on-first-login true
ensure_config force-password-reset-days true "$PASSWORD_MAX_AGE_DAYS"

# --- Report ---
to_json_array() {
    if (($# == 0)); then
        echo '[]'
    else
        printf '%s\n' "$@" | jq -R . | jq -s .
    fi
}
if [[ -n ${FINERACT_POST_INSTALL_REPORT:-} ]]; then
    jq -n --arg mode "$MODE" --arg tenant "$TENANT" --arg user "$ACTING_USER" \
        --argjson changes "$(to_json_array "${CHANGES[@]}")" --argjson drift "$(to_json_array "${DRIFT[@]}")" \
        --argjson notes "$(to_json_array "${NOTES[@]}")" \
        '{mode: $mode, tenant: $tenant, actingUser: $user, changes: $changes, differences: $drift, notes: $notes}' \
        > "$FINERACT_POST_INSTALL_REPORT"
fi
if [[ $MODE == check ]]; then
    if ((${#DRIFT[@]} > 0)); then
        log "${#DRIFT[@]} setting(s) differ from the hardened baseline"
        exit 3
    fi
    log "tenant $TENANT matches the hardened baseline"
else
    log "${#CHANGES[@]} change(s) applied to tenant $TENANT"
fi
