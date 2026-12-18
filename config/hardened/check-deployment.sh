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

# Black-box checks of a running Fineract against the hardened baseline, from a client's point of view.
# It changes nothing on the server, needs no credentials, and its output can be kept as evidence.
# The default-credential checks make one failed sign-in per seeded account name; these show up in the
# server's access log as 401 responses.
#
# Environment:
#   FINERACT_URL                         https:// base URL including the context path
#   FINERACT_TENANT                      tenant identifier (default: default)
#   FINERACT_CA_CERT                     CA bundle to verify the server certificate (default: system store)
#   FINERACT_CHECK_ALLOWED_ORIGIN        a front-end origin that must be allowed by CORS (optional)
#   FINERACT_CHECK_FOREIGN_ORIGIN        an origin that must be refused (default: https://untrusted.example.invalid)
#   FINERACT_CHECK_EXPECTED_CERT_SHA256  expected SHA-256 certificate fingerprint (optional)
#   FINERACT_CHECK_DEFAULT_CREDENTIALS   try the seeded demo credentials (default: true)
#   FINERACT_CHECK_REPORT                optional path for a JSON report
#
# Exit status: 0 when every check passes, 1 otherwise.

set -euo pipefail

FINERACT_URL=${FINERACT_URL:-}
[[ $FINERACT_URL == https://* ]] || {
    echo "check-deployment: FINERACT_URL must be the https:// base URL" >&2
    exit 64
}
FINERACT_URL=${FINERACT_URL%/}
TENANT=${FINERACT_TENANT:-default}
ALLOWED_ORIGIN=${FINERACT_CHECK_ALLOWED_ORIGIN:-}
FOREIGN_ORIGIN=${FINERACT_CHECK_FOREIGN_ORIGIN:-https://untrusted.example.invalid}
EXPECTED_FINGERPRINT=${FINERACT_CHECK_EXPECTED_CERT_SHA256:-}
CHECK_DEFAULT_CREDENTIALS=${FINERACT_CHECK_DEFAULT_CREDENTIALS:-true}

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

CURL=(curl --silent --show-error --proto "=https" --max-time 30 -H "Fineract-Platform-TenantId: $TENANT")
if [[ -n ${FINERACT_CA_CERT:-} ]]; then
    CURL+=(--cacert "$FINERACT_CA_CERT")
fi

RESULTS=$WORK/results.jsonl
: > "$RESULTS"
result() {
    jq -cn --arg check "$1" --arg status "$2" --arg detail "${3:-}" '{check: $check, status: $status, detail: $detail}' >> "$RESULTS"
    printf '%-4s %s%s\n' "$2" "$1" "${3:+ - $3}"
}

# request METHOD PATH [CURL_ARGS...]: sets STATUS; body in $WORK/body, headers in $WORK/headers
request() {
    local method=$1 path=$2
    shift 2
    : > "$WORK/body"
    : > "$WORK/headers"
    STATUS=$("${CURL[@]}" -X "$method" -o "$WORK/body" -D "$WORK/headers" -w '%{http_code}' "$@" "$FINERACT_URL/$path" 2> "$WORK/curl-error") || STATUS=000
}
header() {
    grep -i "^$1:" "$WORK/headers" | tail -n 1 | cut -d: -f2- | tr -d '\r' | sed 's/^ *//' || true
}

# --- Transport security ---
request GET actuator/health
if [[ $STATUS == 000 ]]; then
    result "TLS: certificate verified by the client" FAIL "$(tr '\n' ' ' < "$WORK/curl-error")"
else
    result "TLS: certificate verified by the client" PASS "HTTPS request completed with certificate verification on"
fi

host_port=${FINERACT_URL#https://}
host_port=${host_port%%/*}
host=${host_port%:*}
port=443
[[ $host_port == *:* ]] && port=${host_port##*:}
if command -v openssl > /dev/null; then
    openssl s_client -connect "$host:$port" -servername "$host" < /dev/null > "$WORK/s_client" 2> /dev/null || true
    protocol=$(grep -m1 -oE 'TLSv1(\.[0-3])?' "$WORK/s_client" || true)
    case $protocol in
        TLSv1.2 | TLSv1.3) result "TLS: negotiated protocol" PASS "$protocol" ;;
        "") result "TLS: negotiated protocol" FAIL "could not determine the negotiated protocol" ;;
        *) result "TLS: negotiated protocol" FAIL "$protocol" ;;
    esac
    if openssl x509 -noout < "$WORK/s_client" 2> /dev/null; then
        details=$(openssl x509 -noout -subject -issuer -enddate -fingerprint -sha256 < "$WORK/s_client" | tr '\n' ';')
        result "TLS: server certificate" INFO "$details"
        if openssl x509 -noout -checkend 2592000 < "$WORK/s_client" > /dev/null; then
            result "TLS: certificate valid for at least 30 more days" PASS
        else
            result "TLS: certificate valid for at least 30 more days" FAIL "expires within 30 days"
        fi
        if [[ -n $EXPECTED_FINGERPRINT ]]; then
            actual=$(openssl x509 -noout -fingerprint -sha256 < "$WORK/s_client" | cut -d= -f2 | tr -d ':' | tr '[:upper:]' '[:lower:]')
            expected=$(tr -d ':' <<< "$EXPECTED_FINGERPRINT" | tr '[:upper:]' '[:lower:]')
            if [[ $actual == "$expected" ]]; then
                result "TLS: certificate is the expected one" PASS "$actual"
            else
                result "TLS: certificate is the expected one" FAIL "served $actual"
            fi
        fi
    fi
else
    result "TLS: certificate details" INFO "openssl not installed; skipped"
fi

# --- API authentication and HSTS ---
request GET api/v1/offices
if [[ $STATUS == 401 ]]; then
    result "API: unauthenticated request refused" PASS "HTTP 401"
else
    result "API: unauthenticated request refused" FAIL "HTTP $STATUS"
fi
hsts=$(header Strict-Transport-Security)
max_age=$(grep -oE 'max-age=[0-9]+' <<< "$hsts" | cut -d= -f2 || true)
if [[ -n $max_age && $max_age -ge 31536000 ]]; then
    result "HSTS header on API responses" PASS "$hsts"
else
    result "HSTS header on API responses" FAIL "${hsts:-missing}"
fi

# --- CORS ---
preflight_headers=(-H "Access-Control-Request-Method: GET" -H "Access-Control-Request-Headers: authorization,content-type,fineract-platform-tenantid")
request OPTIONS api/v1/offices -H "Origin: $FOREIGN_ORIGIN" "${preflight_headers[@]}"
acao=$(header Access-Control-Allow-Origin)
if [[ -z $acao ]]; then
    result "CORS: preflight from a foreign origin refused" PASS "HTTP $STATUS, no Access-Control-Allow-Origin for $FOREIGN_ORIGIN"
else
    result "CORS: preflight from a foreign origin refused" FAIL "HTTP $STATUS, Access-Control-Allow-Origin: $acao"
fi
request GET api/v1/offices -H "Origin: $FOREIGN_ORIGIN"
acao=$(header Access-Control-Allow-Origin)
if [[ -z $acao ]]; then
    result "CORS: request from a foreign origin gets no CORS grant" PASS "HTTP $STATUS"
else
    result "CORS: request from a foreign origin gets no CORS grant" FAIL "Access-Control-Allow-Origin: $acao"
fi
if [[ -n $ALLOWED_ORIGIN ]]; then
    request OPTIONS api/v1/offices -H "Origin: $ALLOWED_ORIGIN" "${preflight_headers[@]}"
    acao=$(header Access-Control-Allow-Origin)
    if [[ $STATUS == 2* && $acao == "$ALLOWED_ORIGIN" ]]; then
        result "CORS: preflight from the allowed origin accepted" PASS "HTTP $STATUS, Access-Control-Allow-Origin: $acao"
    else
        result "CORS: preflight from the allowed origin accepted" FAIL "HTTP $STATUS, Access-Control-Allow-Origin: ${acao:-missing}"
    fi
fi

# --- Actuator ---
request GET actuator/health
if [[ $STATUS == 200 ]] && jq -e '(keys - ["status", "groups"]) == [] and .status == "UP"' "$WORK/body" > /dev/null 2>&1; then
    result "Actuator: health shows status only" PASS "$(tr -d '\n' < "$WORK/body" | cut -c1-200)"
else
    result "Actuator: health shows status only" FAIL "HTTP $STATUS $(tr -d '\n' < "$WORK/body" | cut -c1-200)"
fi
request GET actuator/info
if [[ $STATUS != 200 ]] || ! jq -e 'has("git") or has("build")' "$WORK/body" > /dev/null 2>&1; then
    result "Actuator: build and git information not exposed" PASS "actuator/info HTTP $STATUS"
else
    result "Actuator: build and git information not exposed" FAIL "actuator/info HTTP $STATUS exposes build or git details"
fi
exposed=()
summary=()
for endpoint in actuator actuator/env actuator/configprops actuator/beans actuator/heapdump actuator/threaddump \
    actuator/loggers actuator/metrics actuator/mappings actuator/prometheus actuator/scheduledtasks actuator/conditions \
    actuator/caches actuator/shutdown actuator/health/db actuator/health/diskSpace; do
    request GET "$endpoint"
    summary+=("$endpoint=$STATUS")
    [[ $STATUS == 200 ]] && exposed+=("$endpoint")
done
if ((${#exposed[@]} == 0)); then
    result "Actuator: management endpoints other than health not exposed" PASS "${summary[*]}"
else
    result "Actuator: management endpoints other than health not exposed" FAIL "exposed: ${exposed[*]}"
fi

# --- API documentation ---
exposed=()
summary=()
for endpoint in api-docs v3/api-docs swagger-ui.html swagger-ui/index.html; do
    request GET "$endpoint"
    summary+=("$endpoint=$STATUS")
    [[ $STATUS == 200 ]] && exposed+=("$endpoint")
done
if ((${#exposed[@]} == 0)); then
    result "Generated API documentation and Swagger UI disabled" PASS "${summary[*]}"
else
    result "Generated API documentation and Swagger UI disabled" FAIL "exposed: ${exposed[*]}"
fi

# --- Seeded demo credentials ---
if [[ $CHECK_DEFAULT_CREDENTIALS == true ]]; then
    for username in mifos interopUser system; do
        request GET api/v1/offices -u "$username:password"
        if [[ $STATUS == 401 ]]; then
            result "Seeded account $username: demo password rejected" PASS "HTTP 401"
        else
            result "Seeded account $username: demo password rejected" FAIL "HTTP $STATUS"
        fi
    done
fi

if [[ -n ${FINERACT_CHECK_REPORT:-} ]]; then
    jq -s --arg url "$FINERACT_URL" --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '{url: $url, checkedAt: $at, results: .}' "$RESULTS" > "$FINERACT_CHECK_REPORT"
fi
failed=$(jq -s 'map(select(.status == "FAIL")) | length' "$RESULTS")
echo "check-deployment: $(jq -s 'map(select(.status == "PASS")) | length' "$RESULTS") passed, $failed failed"
[[ $failed == 0 ]]
