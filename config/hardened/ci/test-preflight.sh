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

# Runs config/hardened/preflight.sh against good and bad configurations and records the outcome.
#   PREFLIGHT_IMAGE=<image>   run inside that image, as its default user, with the image's /bin/sh
#   PREFLIGHT_SHELL=<shell>   otherwise run locally with this shell (default: sh)

set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
HARDENED_DIR=$(dirname "$HERE")
# shellcheck source=config/hardened/ci/lib.sh
source "$HERE/lib.sh"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
chmod 755 "$WORK"

random_hex() {
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'
}
DB_PASSWORD=$(random_hex)
MASTER_PASSWORD=$(random_hex)
KEY_STORE_PASSWORD=$(random_hex)
printf 'not a real keystore' > "$WORK/keystore.p12"
printf '%s\n' "$DB_PASSWORD" > "$WORK/db-password"
chmod 644 "$WORK/keystore.p12" "$WORK/db-password"

if [[ -n ${PREFLIGHT_IMAGE:-} ]]; then
    SECRETS_PATH=/run/preflight-test
else
    SECRETS_PATH=$WORK
fi
read -r -a SHELL_CMD <<< "${PREFLIGHT_SHELL:-sh}"

base_env() {
    cat <<EOF
SPRING_PROFILES_ACTIVE=hardened
FINERACT_HIKARI_JDBC_URL=jdbc:postgresql://db:5432/fineract_tenants
FINERACT_HIKARI_USERNAME=fineract
FINERACT_HIKARI_PASSWORD=$DB_PASSWORD
FINERACT_DEFAULT_TENANTDB_HOSTNAME=db
FINERACT_DEFAULT_TENANTDB_UID=fineract
FINERACT_DEFAULT_TENANTDB_PWD=$DB_PASSWORD
FINERACT_DEFAULT_TENANTDB_MASTER_PASSWORD=$MASTER_PASSWORD
FINERACT_DEFAULT_MASTER_PASSWORD=$MASTER_PASSWORD
FINERACT_SERVER_SSL_KEY_STORE=file:$SECRETS_PATH/keystore.p12
FINERACT_SERVER_SSL_KEY_STORE_PASSWORD=$KEY_STORE_PASSWORD
FINERACT_SECURITY_CORS_ALLOWED_ORIGIN_PATTERNS=https://app.example.test,https://*.example.test
EOF
}

# run_case NAME EXPECTED_EXIT [VAR=value | -VAR]... [-- ARGS...]
#   VAR=value sets or replaces a variable, -VAR removes it, ARGS are passed to preflight.sh.
run_case() {
    local name=$1 expected=$2
    shift 2
    local env_file=$WORK/case.env out=$WORK/out.txt rc=0 leaked=no args=()
    base_env > "$env_file"
    while (($#)); do
        case $1 in
            --)
                shift
                args=("$@")
                break
                ;;
            -*) sed -i "/^${1#-}=/d" "$env_file" ;;
            *)
                sed -i "/^${1%%=*}=/d" "$env_file"
                printf '%s\n' "$1" >> "$env_file"
                ;;
        esac
        shift
    done
    if [[ -n ${PREFLIGHT_IMAGE:-} ]]; then
        docker run --rm --env-file "$env_file" --entrypoint /bin/sh \
            -v "$HARDENED_DIR/preflight.sh:/opt/hardened/preflight.sh:ro" -v "$WORK:$SECRETS_PATH:ro" \
            "$PREFLIGHT_IMAGE" /opt/hardened/preflight.sh --check-only "${args[@]}" > "$out" 2>&1 || rc=$?
    else
        local envs=()
        mapfile -t envs < "$env_file"
        env -i PATH="$PATH" "${envs[@]}" "${SHELL_CMD[@]}" "$HARDENED_DIR/preflight.sh" --check-only "${args[@]}" > "$out" 2>&1 || rc=$?
    fi
    for secret in "$DB_PASSWORD" "$MASTER_PASSWORD" "$KEY_STORE_PASSWORD"; do
        if grep -qF -- "$secret" "$out"; then
            leaked=yes
        fi
    done
    if [[ $rc == "$expected" && $leaked == no ]]; then
        record "preflight: $name" PASS "exit $rc$(grep -m1 'ERROR' "$out" | sed 's/^preflight: ERROR: /, /' || true)"
    else
        record "preflight: $name" FAIL "exit $rc (expected $expected), secret printed: $leaked, output: $(tr '\n' ' ' < "$out" | cut -c1-600)"
    fi
}

run_case "complete hardened configuration starts" 0
run_case "secrets read from *_FILE variables" 0 -FINERACT_HIKARI_PASSWORD "FINERACT_HIKARI_PASSWORD_FILE=$SECRETS_PATH/db-password"
run_case "TLS at a reverse proxy, when declared" 0 FINERACT_SERVER_SSL_ENABLED=false FINERACT_HARDENED_TLS_TERMINATED_AT_PROXY=true -FINERACT_SERVER_SSL_KEY_STORE -FINERACT_SERVER_SSL_KEY_STORE_PASSWORD
run_case "outbound verification explicitly on" 0 FINERACT_INSECURE_HTTP_CLIENT=false
run_case "missing database password" 78 -FINERACT_HIKARI_PASSWORD
run_case "missing tenant master password" 78 -FINERACT_DEFAULT_TENANTDB_MASTER_PASSWORD
run_case "missing CORS allow-list" 78 -FINERACT_SECURITY_CORS_ALLOWED_ORIGIN_PATTERNS
run_case "well-known default database password" 78 FINERACT_DEFAULT_TENANTDB_PWD=postgres
run_case "well-known default master password" 78 FINERACT_DEFAULT_MASTER_PASSWORD=fineract
run_case "short secret" 78 FINERACT_HIKARI_PASSWORD=Short-Secret1
run_case "secret and secret file both set" 78 "FINERACT_HIKARI_PASSWORD_FILE=$SECRETS_PATH/db-password"
run_case "unreadable secret file" 78 -FINERACT_HIKARI_PASSWORD FINERACT_HIKARI_PASSWORD_FILE=/nonexistent/db-password
run_case "bundled demo keystore" 78 FINERACT_SERVER_SSL_KEY_STORE=classpath:keystore.jks FINERACT_SERVER_SSL_KEY_STORE_PASSWORD=openmf
run_case "no keystore configured" 78 -FINERACT_SERVER_SSL_KEY_STORE
run_case "TLS disabled without a proxy" 78 FINERACT_SERVER_SSL_ENABLED=false
run_case "CORS wildcard" 78 "FINERACT_SECURITY_CORS_ALLOWED_ORIGIN_PATTERNS=*"
run_case "CORS any https origin" 78 "FINERACT_SECURITY_CORS_ALLOWED_ORIGIN_PATTERNS=https://*"
run_case "CORS plain http origin" 78 FINERACT_SECURITY_CORS_ALLOWED_ORIGIN_PATTERNS=https://app.example.test,http://app.example.test
run_case "insecure outbound client via env" 78 FINERACT_INSECURE_HTTP_CLIENT=true
run_case "HSTS disabled via env" 78 FINERACT_SECURITY_HSTS_ENABLED=false
run_case "actuator exposure via env" 78 "MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE=*"
run_case "server TLS override via env" 78 SERVER_SSL_ENABLED=false
run_case "datasource override via env" 78 SPRING_DATASOURCE_HIKARI_PASSWORD=AnotherPassword-1234
run_case "Swagger UI via env" 78 SPRINGDOC_SWAGGER_UI_ENABLED=true
run_case "external configuration file" 78 SPRING_CONFIG_ADDITIONAL_LOCATION=file:/tmp/extra.properties
run_case "hardened profile not last" 78 SPRING_PROFILES_ACTIVE=hardened,test
run_case "hardened profile missing" 78 SPRING_PROFILES_ACTIVE=test
run_case "Java debugger in JAVA_TOOL_OPTIONS" 78 "JAVA_TOOL_OPTIONS=-Xmx1g -agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5000"
run_case "insecure webhook client in JAVA_TOOL_OPTIONS" 78 "JAVA_TOOL_OPTIONS=-Xmx1g -Dfineract.insecureHttpClient=true"
run_case "actuator override on the command line" 78 -- "--management.endpoints.web.exposure.include=*"
run_case "profile override on the command line" 78 -- "-Dspring.profiles.active=test"
