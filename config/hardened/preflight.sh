#!/bin/sh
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

# Startup gate for the "hardened" Spring profile. Use it as the container entrypoint in front of the
# image's own java command:
#
#   sh preflight.sh java ... org.apache.fineract.ServerApplication   # checks, then exec's the command
#   sh preflight.sh --check-only                                       # checks only
#
# It refuses to start (exit 78) when a required variable is missing, a secret is short or a well-known
# default, the demo keystore would be used, CORS allows any origin, or an environment variable, JVM
# option or argument would override a value that application-hardened.properties pins. It prints
# variable names only, never values.
#
# Every secret can be supplied from a file instead: set <NAME>_FILE to a readable path (for example a
# Docker or Kubernetes secret) and leave <NAME> unset.

set -eu
set -f

EX_CONFIG=78
errors=0

fail() {
    printf 'preflight: ERROR: %s\n' "$*" >&2
    errors=$((errors + 1))
}

warn() {
    printf 'preflight: WARNING: %s\n' "$*" >&2
}

# Variable names passed to these helpers are fixed strings in this script, never user input.
get() {
    eval "printf '%s' \"\${$1:-}\""
}

is_set() {
    eval "[ -n \"\${$1+x}\" ]"
}

lower() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

is_true() {
    [ "$(lower "$1")" = "true" ]
}

SECRETS="FINERACT_HIKARI_PASSWORD FINERACT_DEFAULT_TENANTDB_PWD FINERACT_DEFAULT_TENANTDB_MASTER_PASSWORD FINERACT_DEFAULT_MASTER_PASSWORD FINERACT_SERVER_SSL_KEY_STORE_PASSWORD"

REQUIRED="FINERACT_HIKARI_JDBC_URL FINERACT_HIKARI_USERNAME FINERACT_HIKARI_PASSWORD FINERACT_DEFAULT_TENANTDB_HOSTNAME FINERACT_DEFAULT_TENANTDB_UID FINERACT_DEFAULT_TENANTDB_PWD FINERACT_DEFAULT_TENANTDB_MASTER_PASSWORD FINERACT_DEFAULT_MASTER_PASSWORD FINERACT_SECURITY_CORS_ALLOWED_ORIGIN_PATTERNS"

# Values published in Fineract's documentation, sample env files or images.
KNOWN_DEFAULTS="postgres fineract openmf root password mysql mariadb mifos admin changeme secret skdcnwauicn2ucnaecasdsajdnizucawencascdca"

check_only=false
if [ "${1:-}" = "--check-only" ]; then
    check_only=true
    shift
fi

# --- Load <NAME>_FILE secrets ---
for name in $SECRETS; do
    file=$(get "${name}_FILE")
    [ -n "$file" ] || continue
    if [ -n "$(get "$name")" ]; then
        fail "$name and ${name}_FILE are both set; set only one of them"
        continue
    fi
    if [ ! -r "$file" ]; then
        fail "${name}_FILE points to a file that does not exist or is not readable"
        continue
    fi
    value=$(cat -- "$file")
    export "$name=$value"
    unset "${name}_FILE"
done
unset value file

# --- Process identity ---
if [ "$(id -u)" = "0" ]; then
    fail "the server must not run as root; run the container as an unprivileged user"
fi

# --- Profile ---
profiles=$(get SPRING_PROFILES_ACTIVE | tr -d ' ')
if [ "${profiles##*,}" != "hardened" ]; then
    fail "SPRING_PROFILES_ACTIVE must list 'hardened' last so that no other profile overrides it"
fi
for name in SPRING_PROFILES_INCLUDE SPRING_PROFILES_DEFAULT; do
    if is_set "$name"; then
        fail "$name must not be set; list every profile in SPRING_PROFILES_ACTIVE with 'hardened' last"
    fi
done

# --- Required variables ---
for name in $REQUIRED; do
    if [ -z "$(get "$name")" ]; then
        fail "$name is not set"
    fi
done

# --- Secret strength ---
check_secret() {
    secret=$(get "$1")
    [ -n "$secret" ] || return 0
    secret_lower=$(lower "$secret")
    for known in $KNOWN_DEFAULTS; do
        if [ "$secret_lower" = "$known" ]; then
            fail "$1 uses a well-known default value"
            return 0
        fi
    done
    if [ "${#secret}" -lt 16 ]; then
        fail "$1 is shorter than 16 characters"
    fi
}
for name in $SECRETS; do
    check_secret "$name"
done
unset secret secret_lower

jdbc_url=$(get FINERACT_HIKARI_JDBC_URL)
case "$(lower "$jdbc_url")" in
    *password=*) fail "FINERACT_HIKARI_JDBC_URL must not contain a password; use FINERACT_HIKARI_PASSWORD" ;;
esac
case "$(lower "$jdbc_url $(get FINERACT_DEFAULT_TENANTDB_CONN_PARAMS)")" in
    *sslmode=verify-full* | *sslmode=verify-ca* | *sslmode=verify_identity* | *sslmode=verify_ca*) ;;
    *)
        if is_true "$(get FINERACT_HARDENED_REQUIRE_DB_TLS)"; then
            fail "the database connection does not verify the server certificate (add sslmode=verify-full to FINERACT_HIKARI_JDBC_URL and FINERACT_DEFAULT_TENANTDB_CONN_PARAMS)"
        else
            warn "the database connection does not verify the server certificate; set sslmode=verify-full unless the database is only reachable on a private network"
        fi
        ;;
esac

# --- TLS ---
ssl_enabled=$(get FINERACT_SERVER_SSL_ENABLED)
case "$(lower "${ssl_enabled:-true}")" in
    true)
        key_store=$(get FINERACT_SERVER_SSL_KEY_STORE)
        case "$key_store" in
            "") fail "FINERACT_SERVER_SSL_KEY_STORE is not set; the bundled demo keystore is not allowed" ;;
            classpath:*) fail "FINERACT_SERVER_SSL_KEY_STORE must point to your own keystore file, not a classpath resource" ;;
            *)
                if [ ! -r "${key_store#file:}" ]; then
                    fail "FINERACT_SERVER_SSL_KEY_STORE points to a file that does not exist or is not readable"
                fi
                ;;
        esac
        if [ -z "$(get FINERACT_SERVER_SSL_KEY_STORE_PASSWORD)" ]; then
            fail "FINERACT_SERVER_SSL_KEY_STORE_PASSWORD is not set"
        fi
        ;;
    false)
        if ! is_true "$(get FINERACT_HARDENED_TLS_TERMINATED_AT_PROXY)"; then
            fail "FINERACT_SERVER_SSL_ENABLED=false requires FINERACT_HARDENED_TLS_TERMINATED_AT_PROXY=true (a reverse proxy terminates TLS and the server port is reachable only from it)"
        fi
        ;;
    *) fail "FINERACT_SERVER_SSL_ENABLED must be true or false" ;;
esac

# --- CORS ---
old_ifs=$IFS
IFS=,
for pattern in $(get FINERACT_SECURITY_CORS_ALLOWED_ORIGIN_PATTERNS); do
    pattern=$(printf '%s' "$pattern" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    case "$pattern" in
        "") ;;
        "*" | "https://*" | "https://*:*" | "*://*") fail "FINERACT_SECURITY_CORS_ALLOWED_ORIGIN_PATTERNS must not allow every origin" ;;
        http://*) fail "FINERACT_SECURITY_CORS_ALLOWED_ORIGIN_PATTERNS must list https:// origins only" ;;
        https://*) ;;
        *) fail "FINERACT_SECURITY_CORS_ALLOWED_ORIGIN_PATTERNS entries must start with https://" ;;
    esac
done
IFS=$old_ifs

# --- Environment variables that would override pinned values ---
# Spring Boot binds environment variables to properties (for example FINERACT_INSECURE_HTTP_CLIENT to
# fineract.insecure-http-client) with higher precedence than profile files.
expect_unset_or() {
    if is_set "$1" && [ "$(lower "$(get "$1")")" != "$2" ]; then
        fail "$1 would override a hardened setting; remove it (only '$2' is accepted)"
    fi
}
expect_unset_or FINERACT_INSECURE_HTTP_CLIENT false
expect_unset_or FINERACT_INSECUREHTTPCLIENT false
expect_unset_or FINERACT_SECURITY_HSTS_ENABLED true
expect_unset_or FINERACT_SECURITY_CORS_ENABLED true
expect_unset_or FINERACT_LOGGING_JSON_ENABLED true
expect_unset_or FINERACT_IP_TRACKING_ENABLED true
expect_unset_or FINERACT_IPTRACKING_ENABLED true
expect_unset_or FINERACT_CORRELATION_ENABLED true
expect_unset_or FINERACT_COMMAND_AUDIT_ENABLED true
expect_unset_or FINERACT_HOOKS_ALLOW_PRIVATE_ADDRESSES false
expect_unset_or FINERACT_HOOKS_ALLOWPRIVATEADDRESSES false
expect_unset_or FINERACT_JPA_STATEMENTLOGGINGENABLED false
expect_unset_or SPRINGDOC_API_DOCS_ENABLED false
expect_unset_or SPRINGDOC_APIDOCS_ENABLED false
expect_unset_or SPRINGDOC_SWAGGER_UI_ENABLED false
expect_unset_or SPRINGDOC_SWAGGERUI_ENABLED false

for name in $(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p'); do
    case "$name" in
        MANAGEMENT_ENDPOINT_* | MANAGEMENT_ENDPOINTS_* | MANAGEMENT_INFO_* | SERVER_SSL_* | SERVER_TOMCAT_ACCESSLOG_* | \
            SPRING_DATASOURCE_* | FINERACT_DATABASE_* | FINERACT_TENANT_HOST | FINERACT_TENANT_USERNAME | \
            FINERACT_TENANT_PASSWORD | FINERACT_TENANT_MASTER*)
            fail "$name would override a hardened setting; use the FINERACT_* variables documented in the env template"
            ;;
    esac
done

external_config=false
for name in SPRING_APPLICATION_JSON SPRING_CONFIG_LOCATION SPRING_CONFIG_ADDITIONAL_LOCATION SPRING_CONFIG_IMPORT; do
    if is_set "$name"; then
        external_config=true
        if is_true "$(get FINERACT_HARDENED_ALLOW_EXTERNAL_CONFIG)"; then
            warn "$name loads configuration that this script cannot check; review it against application-hardened.properties"
        else
            fail "$name loads configuration that can override the hardened profile; remove it or set FINERACT_HARDENED_ALLOW_EXTERNAL_CONFIG=true after reviewing that configuration"
        fi
    fi
done

# --- JVM options and command-line arguments ---
check_word() {
    source_name=$1
    word=$2
    case "$word" in
        -agentlib:jdwp* | -Xrunjdwp* | -Xdebug)
            fail "$source_name enables the Java debugger"
            return 0
            ;;
        -Dcom.sun.management.jmxremote*)
            fail "$source_name enables remote JMX"
            return 0
            ;;
        -D*=* | --*=*) ;;
        *) return 0 ;;
    esac
    key=${word#-D}
    key=${key#--}
    value=${key#*=}
    key=$(lower "${key%%=*}")
    case "$key" in
        fineract.insecurehttpclient)
            [ "$(lower "$value")" = "false" ] || fail "$source_name sets $key; outbound certificate verification must stay on"
            ;;
        management.endpoint* | management.info.* | server.ssl.* | server.tomcat.accesslog.* | fineract.security.* | \
            fineract.insecure-http-client | fineract.hooks.* | fineract.logging.* | fineract.ip-tracking.* | fineract.correlation.* | \
            fineract.tenant.* | fineract.database.* | fineract.command.audit.* | fineract.jpa.* | spring.datasource.* | \
            spring.config.* | spring.profiles.* | spring.application.json | springdoc.*)
            fail "$source_name overrides hardened setting $key"
            ;;
    esac
}
for name in JAVA_TOOL_OPTIONS JDK_JAVA_OPTIONS JAVA_OPTS; do
    for word in $(get "$name"); do
        check_word "$name" "$word"
    done
done
for word in "$@"; do
    check_word "the command line" "$word"
done

if [ "$errors" -gt 0 ]; then
    printf 'preflight: %d problem(s) found; refusing to start Fineract with the hardened profile\n' "$errors" >&2
    exit "$EX_CONFIG"
fi
printf 'preflight: hardened configuration checks passed%s\n' "$([ "$external_config" = true ] && printf ' (with reviewed external configuration)')" >&2

if [ "$check_only" = true ]; then
    exit 0
fi
if [ "$#" -eq 0 ]; then
    printf 'preflight: no command given to start the server\n' >&2
    exit 64
fi
set +f
exec "$@"
