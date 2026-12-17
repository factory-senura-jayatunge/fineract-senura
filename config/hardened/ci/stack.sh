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

# Manages the CI stack in docker-compose.yml.
#   stack.sh prepare   generate throwaway secrets, a CA, the server keystore, the probe certificate and
#                      the compose override that runs the image's own java command behind preflight.sh
#   stack.sh up        start the stack and wait until Fineract reports UP
#   stack.sh logs DIR  save container logs and state to DIR
#   stack.sh down      stop the stack and remove its volumes
# Requires CI_WORK (a scratch directory) and FINERACT_IMAGE.

set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
: "${CI_WORK:?CI_WORK must point to a scratch directory}"
: "${FINERACT_IMAGE:?FINERACT_IMAGE must name the image to test}"

compose() {
    docker compose --env-file "$CI_WORK/compose.env" -f "$HERE/docker-compose.yml" -f "$CI_WORK/compose-command.yml" "$@"
}

prepare() {
    local secrets=$CI_WORK/secrets probe=$CI_WORK/probe client=$CI_WORK/client keys=$CI_WORK/keys
    mkdir -p "$secrets" "$probe" "$client" "$keys"
    chmod 700 "$keys" "$client"

    openssl rand -hex 24 > "$secrets/db-password"
    openssl rand -hex 24 > "$secrets/master-password"
    openssl rand -hex 24 > "$secrets/keystore-password"
    # Fineract's password policy rejects consecutive repeated characters; tr -s squeezes them out.
    printf '%s!Kq7\n' "$(openssl rand -hex 16 | tr -s '0-9a-f')" > "$client/admin-password"
    printf 'password\n' > "$client/mifos-password"
    if [[ -n ${GITHUB_ACTIONS:-} ]]; then
        for file in "$secrets/db-password" "$secrets/master-password" "$secrets/keystore-password" "$client/admin-password"; do
            echo "::add-mask::$(cat "$file")"
        done
    fi

    openssl req -x509 -newkey rsa:3072 -sha256 -days 90 -nodes -subj "/CN=Fineract hardened CI CA" \
        -keyout "$keys/ca.key" -out "$client/ca.crt" 2> /dev/null
    openssl req -newkey rsa:3072 -nodes -subj "/CN=localhost" -keyout "$keys/server.key" -out "$keys/server.csr" 2> /dev/null
    printf 'subjectAltName=DNS:localhost,DNS:fineract,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$keys/server.ext"
    openssl x509 -req -sha256 -days 90 -in "$keys/server.csr" -CA "$client/ca.crt" -CAkey "$keys/ca.key" -CAcreateserial \
        -extfile "$keys/server.ext" -out "$keys/server.crt" 2> /dev/null
    openssl pkcs12 -export -name fineract -inkey "$keys/server.key" -in "$keys/server.crt" -certfile "$client/ca.crt" \
        -passout "file:$secrets/keystore-password" -out "$secrets/keystore.p12"
    openssl x509 -noout -fingerprint -sha256 -in "$keys/server.crt" | cut -d= -f2 > "$client/server-fingerprint"

    openssl req -x509 -newkey rsa:2048 -sha256 -days 90 -nodes -subj "/CN=tls-probe" \
        -addext "subjectAltName=DNS:tls-probe,DNS:localhost" -keyout "$probe/probe.key" -out "$probe/probe.crt" 2> /dev/null

    # The containers run as unprivileged users that differ from the runner user.
    chmod 755 "$secrets" "$probe"
    chmod 644 "$secrets"/* "$probe"/*

    {
        echo "CI_POSTGRES_ROOT_PASSWORD=$(openssl rand -hex 24)"
        echo "CI_DB_PASSWORD=$(cat "$secrets/db-password")"
        echo "CI_SECRETS_DIR=$secrets"
        echo "CI_PROBE_DIR=$probe"
        echo "FINERACT_IMAGE=$FINERACT_IMAGE"
    } > "$CI_WORK/compose.env"
    chmod 600 "$CI_WORK/compose.env"

    local entrypoint cmd
    entrypoint=$(docker image inspect -f '{{json .Config.Entrypoint}}' "$FINERACT_IMAGE")
    cmd=$(docker image inspect -f '{{json .Config.Cmd}}' "$FINERACT_IMAGE")
    jq -n --argjson e "$entrypoint" --argjson c "$cmd" \
        '(($e // []) + ($c // [])) as $command
         | if ($command | length) == 0 then error("image has no entrypoint") else {services: {fineract: {command: $command}}} end' \
        > "$CI_WORK/compose-command.yml"
    echo "image command: $(jq -c '.services.fineract.command' "$CI_WORK/compose-command.yml")"
}

up() {
    compose up -d
    local url=https://localhost:8443/fineract-provider/actuator/health
    for _ in $(seq 1 90); do
        if curl -fsS --cacert "$CI_WORK/client/ca.crt" "$url" > /dev/null 2>&1; then
            echo "Fineract is UP"
            return 0
        fi
        if [[ $(compose ps -a --format '{{.State}}' fineract) == exited ]]; then
            echo "Fineract exited during startup" >&2
            compose logs --no-color fineract | tail -n 100 >&2
            return 1
        fi
        sleep 10
    done
    echo "Fineract did not become healthy in time" >&2
    compose logs --no-color fineract | tail -n 100 >&2
    return 1
}

logs() {
    local dir=$1
    mkdir -p "$dir"
    compose ps -a > "$dir/compose-ps.txt" 2>&1 || true
    for service in fineract db tls-probe; do
        compose logs --no-color --no-log-prefix "$service" > "$dir/$service.log" 2>&1 || true
    done
}

prepared() {
    if [[ ! -f $CI_WORK/compose.env ]]; then
        echo "stack.sh: the stack was never prepared; nothing to do"
        return 1
    fi
}

case ${1:-} in
    prepare) prepare ;;
    up) up ;;
    logs) if prepared; then logs "${2:?usage: stack.sh logs DIR}"; fi ;;
    down) if prepared; then compose down -v --remove-orphans; fi ;;
    *)
        echo "usage: $0 prepare|up|logs DIR|down" >&2
        exit 64
        ;;
esac
