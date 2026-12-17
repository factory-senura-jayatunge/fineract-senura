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

# End-to-end verification of the hardened profile against the CI stack started by stack.sh up.
# Records every check through lib.sh; reports and log extracts go to $RESULTS_DIR.
# Requires CI_WORK and FINERACT_IMAGE (the same values given to stack.sh) and RESULTS_DIR.
#
# It runs, in order:
#   1. a baseline (the seeded demo login works on a fresh install) and check-deployment.sh before setup
#   2. post-install.sh twice and in --check mode, plus a drift round trip
#   3. check-deployment.sh against the configured server
#   4. login lockout on both sign-in paths (HTTP Basic and POST /authentication)
#   5. outbound TLS: Fineract must refuse an HTTPS endpoint whose certificate it cannot verify
#   6. client IP in the audit trail
#   7. log format, active profile and absence of generated secrets in logs and reports

# shellcheck disable=SC2016 # jq programs reference their --arg variables inside single quotes
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
HARDENED=$(cd "$HERE/.." && pwd)
# shellcheck source=config/hardened/ci/lib.sh
. "$HERE/lib.sh"

: "${CI_WORK:?CI_WORK must point to the directory used by stack.sh}"
: "${FINERACT_IMAGE:?FINERACT_IMAGE must name the image under test}"

URL=https://localhost:8443/fineract-provider
CLIENT=$CI_WORK/client
CA=$CLIENT/ca.crt
LOCKOUT_ATTEMPTS=5
NEW_ADMIN=ci-admin
ALLOWED_ORIGIN=https://app.example.test
REPORTS=$RESULTS_DIR/reports
mkdir -p "$REPORTS"

SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT
RESPONSE=$SCRATCH/response.json

CURL=(curl --silent --show-error --proto "=https" --max-time 60 --cacert "$CA"
    -H "Fineract-Platform-TenantId: default" -H "Accept: application/json" -H "Content-Type: application/json")

# auth_config NAME USERNAME PASSWORD_FILE: prints the path of a curl config holding the Basic credentials
auth_config() {
    local file=$SCRATCH/auth-$1
    printf 'header = "Authorization: Basic %s"\n' "$({
        printf '%s:' "$2"
        tr -d '\r\n' < "$3"
    } | base64 | tr -d '\n')" > "$file"
    echo "$file"
}

# call METHOD PATH AUTH_CONFIG [BODY_FILE]: sets STATUS, response body in $RESPONSE
call() {
    local args=("${CURL[@]}" -X "$1" -K "$3" -o "$RESPONSE" -w '%{http_code}')
    [[ -n ${4:-} ]] && args+=(--data-binary "@$4")
    : > "$RESPONSE"
    STATUS=$("${args[@]}" "$URL/api/v1/$2" 2> "$SCRATCH/curl-error") || STATUS=000
}

# json FILTER [ARGS...]: builds a request body with jq into $SCRATCH/body.json and prints its path
json() {
    jq -n "$@" > "$SCRATCH/body.json"
    echo "$SCRATCH/body.json"
}

new_password() {
    printf '%s!Kq7\n' "$(openssl rand -hex 16 | tr -s '0-9a-f')" > "$1"
    chmod 600 "$1"
    [[ -n ${GITHUB_ACTIONS:-} ]] && echo "::add-mask::$(cat "$1")"
    return 0
}

snapshot_logs() {
    "$HERE/stack.sh" logs "$1" > /dev/null 2>&1
}

run_post_install() {
    local name=$1
    shift
    env FINERACT_URL="$URL" FINERACT_CA_CERT="$CA" \
        FINERACT_ADMIN_USERNAME=mifos FINERACT_ADMIN_PASSWORD_FILE="$CLIENT/mifos-password" \
        FINERACT_NEW_ADMIN_USERNAME="$NEW_ADMIN" FINERACT_NEW_ADMIN_PASSWORD_FILE="$CLIENT/admin-password" \
        FINERACT_NEW_ADMIN_EMAIL=ci-admin@example.test \
        FINERACT_LOCKOUT_MAX_ATTEMPTS="$LOCKOUT_ATTEMPTS" \
        FINERACT_POST_INSTALL_REPORT="$REPORTS/post-install-$name.json" \
        "$HARDENED/post-install.sh" "$@" > "$REPORTS/post-install-$name.log" 2>&1
    local status=$?
    sed "s/^/[post-install $name] /" "$REPORTS/post-install-$name.log"
    return $status
}

run_check_deployment() {
    local name=$1
    shift
    env FINERACT_URL="$URL" FINERACT_CA_CERT="$CA" FINERACT_CHECK_REPORT="$REPORTS/check-deployment-$name.json" "$@" \
        "$HARDENED/check-deployment.sh" > "$REPORTS/check-deployment-$name.log" 2>&1
    local status=$?
    sed "s/^/[check-deployment $name] /" "$REPORTS/check-deployment-$name.log"
    return $status
}

MIFOS_AUTH=$(auth_config mifos mifos "$CLIENT/mifos-password")
ADMIN_AUTH=$(auth_config admin "$NEW_ADMIN" "$CLIENT/admin-password")

echo "== 1. Baseline before post-install"
call GET offices "$MIFOS_AUTH"
if [[ $STATUS == 200 ]]; then
    record "Baseline: seeded demo login works on a fresh install" PASS "mifos signs in with the demo password (HTTP 200) before post-install"
else
    record "Baseline: seeded demo login works on a fresh install" FAIL "HTTP $STATUS; the remaining results start from an unexpected state"
fi
run_check_deployment before
if jq -e '.results | any(.status == "FAIL" and (.check | test("Seeded account mifos")))' "$REPORTS/check-deployment-before.json" > /dev/null 2>&1; then
    record "check-deployment detects the demo password before post-install" PASS "see reports/check-deployment-before.json"
else
    record "check-deployment detects the demo password before post-install" FAIL "the before-setup report did not flag mifos"
fi

echo "== 2. post-install"
if run_post_install run1; then
    record "post-install: first run applies the baseline" PASS "$(jq -r '.changes | length' "$REPORTS/post-install-run1.json") changes, acting as $(jq -r '.actingUser' "$REPORTS/post-install-run1.json")"
else
    record "post-install: first run applies the baseline" FAIL "exit status $?; see reports/post-install-run1.log"
fi
if run_post_install run2 && [[ $(jq -r '.changes | length' "$REPORTS/post-install-run2.json" 2> /dev/null) == 0 ]]; then
    record "post-install: second run changes nothing" PASS "0 changes"
else
    record "post-install: second run changes nothing" FAIL "see reports/post-install-run2.json"
fi
if run_post_install check1 --check; then
    record "post-install --check: no differences after setup" PASS "exit status 0"
else
    record "post-install --check: no differences after setup" FAIL "exit status $?; see reports/post-install-check1.json"
fi

call PUT configurations/name/max-login-retry-attempts "$ADMIN_AUTH" "$(json '{enabled: false}')"
if [[ $STATUS != 2* ]]; then
    record "post-install --check: detects drift" FAIL "could not disable max-login-retry-attempts for the drift test (HTTP $STATUS)"
else
    run_post_install drift --check
    drift_status=$?
    if [[ $drift_status == 3 ]] && jq -e '.differences | any(test("max-login-retry-attempts"))' "$REPORTS/post-install-drift.json" > /dev/null; then
        record "post-install --check: detects drift" PASS "disabled max-login-retry-attempts was reported (exit status 3)"
    else
        record "post-install --check: detects drift" FAIL "exit status $drift_status; see reports/post-install-drift.json"
    fi
    if run_post_install repair && run_post_install check2 --check; then
        record "post-install: re-run repairs drift" PASS "$(jq -r '.changes | join("; ")' "$REPORTS/post-install-repair.json")"
    else
        record "post-install: re-run repairs drift" FAIL "see reports/post-install-repair.log and post-install-check2.log"
    fi
fi

echo "== 3. check-deployment"
run_check_deployment after FINERACT_CHECK_ALLOWED_ORIGIN="$ALLOWED_ORIGIN" \
    FINERACT_CHECK_EXPECTED_CERT_SHA256="$(cat "$CLIENT/server-fingerprint")"
if [[ -s $REPORTS/check-deployment-after.json ]]; then
    jq -c '.results[] | .check = "check-deployment: \(.check)"' "$REPORTS/check-deployment-after.json" >> "$RESULTS_DIR/checks.jsonl"
else
    record "check-deployment: report written" FAIL "see reports/check-deployment-after.log"
fi

echo "== 4. Login lockout"
call GET roles "$ADMIN_AUTH"
role_id=$(jq -r 'first(.[]? | select(.name == "ci-lockout-probe") | .id) // empty' "$RESPONSE")
if [[ -z $role_id ]]; then
    call POST roles "$ADMIN_AUTH" "$(json '{name: "ci-lockout-probe", description: "No permissions; used by the CI lockout checks"}')"
    role_id=$(jq -r '.resourceId // empty' "$RESPONSE")
fi
printf 'wrong-%s\n' "$(openssl rand -hex 8)" > "$SCRATCH/wrong-password"

# login_status PATH USERNAME PASSWORD_FILE: prints the HTTP status of one sign-in on the given path
login_status() {
    local status
    case $1 in
        basic)
            status=$("${CURL[@]}" -K "$(auth_config probe "$2" "$3")" -o /dev/null -w '%{http_code}' "$URL/api/v1/offices") || status=000
            ;;
        authentication)
            status=$("${CURL[@]}" -X POST -o /dev/null -w '%{http_code}' \
                --data-binary "@$(json --arg u "$2" --rawfile p "$3" '{username: $u, password: ($p | rtrimstr("\n"))}')" \
                "$URL/api/v1/authentication") || status=000
            ;;
    esac
    echo "$status"
}

lockout_test() {
    local path=$1 label=$2 username=ci-lockout-$1 password_file=$CLIENT/lockout-$1-password
    local check="Lockout ($label): correct password refused after $LOCKOUT_ATTEMPTS failed attempts"
    new_password "$password_file"
    call POST users "$ADMIN_AUTH" "$(json --arg u "$username" --rawfile p "$password_file" --argjson r "${role_id:-0}" \
        '{username: $u, firstname: "CI", lastname: "Lockout probe", email: "\($u)@example.test", officeId: 1, roles: [$r],
          sendPasswordToEmail: false, password: ($p | rtrimstr("\n")), repeatPassword: ($p | rtrimstr("\n")),
          passwordNeverExpires: true, isLoginRetriesEnabled: true}')"
    local user_id
    user_id=$(jq -r '.resourceId // empty' "$RESPONSE")
    if [[ -z $role_id || -z $user_id ]]; then
        record "$check" FAIL "could not create the probe user (HTTP $STATUS)"
        return
    fi

    local baseline after statuses=() i
    baseline=$(login_status "$path" "$username" "$password_file")
    if [[ $baseline == 401 || $baseline == 000 || $baseline == 5* ]]; then
        record "$check" FAIL "inconclusive: the correct password was not accepted before any failed attempt (HTTP $baseline)"
        return
    fi
    for ((i = 1; i <= LOCKOUT_ATTEMPTS; i++)); do
        statuses+=("$(login_status "$path" "$username" "$SCRATCH/wrong-password")")
    done
    after=$(login_status "$path" "$username" "$password_file")
    local detail="before: HTTP $baseline; wrong password: ${statuses[*]}; correct password afterwards: HTTP $after"
    if [[ $after == 401 ]]; then
        record "$check" PASS "$detail"
        call PUT "users/$user_id" "$ADMIN_AUTH" "$(json '{isLoginRetriesEnabled: false}')"
        call PUT "users/$user_id" "$ADMIN_AUTH" "$(json '{isLoginRetriesEnabled: true}')"
        local unlocked
        unlocked=$(login_status "$path" "$username" "$password_file")
        if [[ $unlocked != 401 && $unlocked != 000 && $unlocked != 5* ]]; then
            record "Lockout ($label): unlock by toggling isLoginRetriesEnabled" PASS "correct password accepted again (HTTP $unlocked)"
        else
            record "Lockout ($label): unlock by toggling isLoginRetriesEnabled" FAIL "HTTP $unlocked after unlock"
        fi
    else
        record "$check" FAIL "$detail; under investigation"
    fi
}
lockout_test basic "HTTP Basic"
lockout_test authentication "POST /authentication"

echo "== 5. Outbound TLS verification"
control=$(curl --silent --show-error --max-time 30 --cacert "$CI_WORK/probe/probe.crt" -o /dev/null -w '%{http_code}' \
    https://localhost:9443/control 2> "$SCRATCH/curl-error") || control=000
if [[ $control == 200 ]]; then
    record "Outbound TLS: probe reachable by a client that trusts its certificate" PASS "HTTP 200"
else
    record "Outbound TLS: probe reachable by a client that trusts its certificate" FAIL "HTTP $control: $(tr '\n' ' ' < "$SCRATCH/curl-error")"
fi
snapshot_logs "$SCRATCH/before-probe"
failed_before=$(grep -c 'probe: TLS handshake failed' "$SCRATCH/before-probe/tls-probe.log")
requests_before=$(grep -c 'probe: HTTP request POST' "$SCRATCH/before-probe/tls-probe.log")

call POST CreditBureauConfiguration/organisationCreditBureau/1 "$ADMIN_AUTH" "$(json '{alias: "ci-tls-probe", isActive: true}')"
echo "organisation credit bureau: HTTP $STATUS"
call GET CreditBureauConfiguration/config/1 "$ADMIN_AUTH"
cp "$RESPONSE" "$SCRATCH/bureau-config.json"
for key in USERNAME PASSWORD SUBSCRIPTIONID SUBSCRIPTIONKEY TOKENURL SEARCHURL CREDITREPORTURL; do
    case $key in
        *URL) value="https://tls-probe:9443/${key,,}" ;;
        *) value="ci-$key" ;;
    esac
    config_id=$(jq -r --arg k "$key" 'first(.[]? | select((.configurationKey // "" | ascii_upcase) == $k) | .creditBureauConfigurationId) // empty' "$SCRATCH/bureau-config.json")
    if [[ -n $config_id ]]; then
        call PUT "CreditBureauConfiguration/configuration/$config_id" "$ADMIN_AUTH" "$(json --arg k "$key" --arg v "$value" '{configkey: $k, value: $v}')"
    else
        call POST CreditBureauConfiguration/configuration/1 "$ADMIN_AUTH" "$(json --arg k "$key" --arg v "$value" '{configkey: $k, value: $v, description: "CI TLS probe"}')"
    fi
    echo "credit bureau setting $key: HTTP $STATUS"
done
call POST creditBureauIntegration/creditReport "$ADMIN_AUTH" "$(json '{creditBureauID: "1", NRC: "CI-TLS-PROBE"}')"
report_status=$STATUS
sleep 5
snapshot_logs "$SCRATCH/after-probe"
failed_after=$(grep -c 'probe: TLS handshake failed' "$SCRATCH/after-probe/tls-probe.log")
requests_after=$(grep -c 'probe: HTTP request POST' "$SCRATCH/after-probe/tls-probe.log")
grep '^probe:' "$SCRATCH/after-probe/tls-probe.log" > "$REPORTS/tls-probe-events.log"
check="Outbound TLS: Fineract refuses a server certificate it cannot verify"
if ((requests_after > requests_before)); then
    record "$check" FAIL "Fineract completed an HTTP request to the untrusted probe"
elif ((failed_after > failed_before)); then
    record "$check" PASS "probe saw $((failed_after - failed_before)) aborted handshake(s) and no request (credit report call: HTTP $report_status)"
else
    record "$check" FAIL "inconclusive: Fineract did not connect to the probe (credit report call: HTTP $report_status)"
fi
if grep -Eq 'PKIX|SSLHandshakeException|unable to find valid certification path' "$SCRATCH/after-probe/fineract.log"; then
    record "Outbound TLS: Fineract logs the certificate validation error" PASS "PKIX/SSLHandshakeException in the application log"
else
    record "Outbound TLS: Fineract logs the certificate validation error" INFO "no PKIX or handshake error text in the application log"
fi

echo "== 6. Audit trail"
call GET "audits?paged=true&limit=500&orderBy=id&sortOrder=DESC" "$ADMIN_AUTH"
jq --arg m "$NEW_ADMIN" '[(if type == "array" then . else .pageItems // [] end)[] | select(.maker == $m)]' "$RESPONSE" > "$SCRATCH/audits.json" 2> /dev/null || echo '[]' > "$SCRATCH/audits.json"
audit_total=$(jq 'length' "$SCRATCH/audits.json")
audit_without_ip=$(jq '[.[] | select((.ip // "") == "")] | length' "$SCRATCH/audits.json")
jq '[.[] | {id, actionName, entityName, maker, madeOnDate, processingResult, ip}]' "$SCRATCH/audits.json" > "$REPORTS/audit-sample.json"
if ((audit_total > 0 && audit_without_ip == 0)); then
    record "Audit trail records the client IP" PASS "$audit_total entries by $NEW_ADMIN, all with an IP address"
else
    record "Audit trail records the client IP" FAIL "HTTP $STATUS; $audit_total entries by $NEW_ADMIN, $audit_without_ip without an IP address"
fi

echo "== 7. Logs"
FINAL=$SCRATCH/final
snapshot_logs "$FINAL"
LOG=$FINAL/fineract.log
jq -cR 'fromjson? | objects' "$LOG" > "$SCRATCH/json-lines" 2> /dev/null
app_lines=$(jq -c 'select(has("level") and has("logger"))' "$SCRATCH/json-lines" | wc -l)
access_lines=$(jq -c 'select(.type == "access")' "$SCRATCH/json-lines" | wc -l)
plain_lines=$(grep -cE '^[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9:.,]+ +(TRACE|DEBUG|INFO|WARN|ERROR) ' "$LOG")
grep -vE '^\{' "$LOG" | grep -vE '^(preflight: |Picked up JAVA_TOOL_OPTIONS)' > "$REPORTS/fineract-non-json-lines.log"
other_lines=$(wc -l < "$REPORTS/fineract-non-json-lines.log")

if ((app_lines > 0 && plain_lines == 0)); then
    record "Logs: application log is JSON" PASS "$app_lines JSON application lines, 0 plain-text log lines"
else
    record "Logs: application log is JSON" FAIL "$app_lines JSON application lines, $plain_lines plain-text log lines"
fi
record "Logs: other non-JSON output" INFO "$other_lines lines (JVM or library output written outside the logger); see reports/fineract-non-json-lines.log"
if ((access_lines > 0)); then
    record "Logs: HTTP access log is JSON" PASS "$access_lines access log entries"
else
    record "Logs: HTTP access log is JSON" FAIL "no access log entries"
fi
if jq -e 'select(.type == "access" and .uri == "/fineract-provider/api/v1/audits")' "$SCRATCH/json-lines" > /dev/null \
    && ! jq -e 'select(.type == "access" and (.uri | contains("?")))' "$SCRATCH/json-lines" > /dev/null; then
    record "Logs: access log omits query strings" PASS "the audits request was logged without its query string"
else
    record "Logs: access log omits query strings" FAIL "query string found, or the audits request was not logged"
fi
if jq -e 'select(.type == "access" and .status == 401)' "$SCRATCH/json-lines" > /dev/null; then
    record "Logs: failed sign-ins appear in the access log" PASS "$(jq -c 'select(.type == "access" and .status == 401)' "$SCRATCH/json-lines" | wc -l) entries with status 401"
else
    record "Logs: failed sign-ins appear in the access log" FAIL "no 401 entries"
fi
if grep -qE 'profiles? (is|are) active.*hardened' "$LOG"; then
    record "Logs: startup records the hardened profile" PASS "$(grep -oE 'profiles? (is|are) active[^,}]*' "$LOG" | head -n 1 | tr -d '\134"')"
else
    record "Logs: startup records the hardened profile" FAIL "no active-profile line naming hardened"
fi
jq -c 'select(.type == "access")' "$SCRATCH/json-lines" | head -n 20 > "$REPORTS/access-log-sample.jsonl"
grep -E 'profiles? (is|are) active' "$LOG" | head -n 3 > "$REPORTS/profile-active.log"

cat "$CI_WORK"/secrets/*-password "$CLIENT/admin-password" "$CLIENT"/lockout-*-password 2> /dev/null \
    | tr -d '\r' | grep -v '^$' > "$SCRATCH/secret-values"
leaks=$(grep -rlFf "$SCRATCH/secret-values" "$FINAL" "$REPORTS" "$RESULTS_DIR/checks.jsonl" 2> /dev/null | sed "s|$SCRATCH/||;s|$RESULTS_DIR/||" | tr '\n' ' ')
if [[ ! -s $SCRATCH/secret-values ]]; then
    record "Logs: no generated secret appears in logs or reports" FAIL "no secret values found to search for"
elif [[ -z $leaks ]]; then
    record "Logs: no generated secret appears in logs or reports" PASS "$(wc -l < "$SCRATCH/secret-values") secret values searched"
else
    record "Logs: no generated secret appears in logs or reports" FAIL "found in: $leaks"
fi
