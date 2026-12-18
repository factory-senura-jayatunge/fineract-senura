# shellcheck shell=bash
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

# Result recording shared by the CI verification scripts. Each check appends one JSON object to
# $RESULTS_DIR/checks.jsonl; summarize turns that file into results.md and fails on any FAIL.

RESULTS_DIR=${RESULTS_DIR:-$PWD/hardening-results}
mkdir -p "$RESULTS_DIR"

record() {
    local check=$1 status=$2 detail=${3:-}
    jq -cn --arg check "$check" --arg status "$status" --arg detail "$detail" \
        '{check: $check, status: $status, detail: $detail}' >> "$RESULTS_DIR/checks.jsonl"
    printf '%-4s %s%s\n' "$status" "$check" "${detail:+ - $detail}"
}

summarize() {
    local file=$RESULTS_DIR/checks.jsonl
    [[ -s $file ]] || { echo "no results recorded" >&2; return 1; }
    {
        echo "# Hardened configuration verification"
        echo
        echo "| Status | Check | Detail |"
        echo "|---|---|---|"
        jq -r '"| \(.status) | \(.check) | \(.detail | gsub("\\|"; "\\\\|") | gsub("\n"; " ")) |"' "$file"
        echo
        jq -rs '"Passed: \(map(select(.status == "PASS")) | length), failed: \(map(select(.status == "FAIL")) | length), informational: \(map(select(.status == "INFO")) | length)"' "$file"
    } > "$RESULTS_DIR/results.md"
    jq -s '.' "$file" > "$RESULTS_DIR/results.json"
    cat "$RESULTS_DIR/results.md"
    ! jq -e 'select(.status == "FAIL")' "$file" > /dev/null
}
