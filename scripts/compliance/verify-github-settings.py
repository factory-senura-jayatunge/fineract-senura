#!/usr/bin/env python3
#
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
#
"""Read-only check of the GitHub settings that the SOC 2 controls rely on.

Run it with your own GitHub login (gh auth login as the repository owner, or a classic
personal access token), not a GitHub App token: GitHub hides most settings from App tokens.

Every check prints one line: PASS, FAIL, CANNOT_READ (the token could not read the setting;
never treated as a pass), INFO (an inventory to review, such as secret names) or MANUAL
(evidence the API cannot provide, such as the account security log). A JSON report with a
UTC timestamp is written to the output directory. The exit code is 0 only when there is no
FAIL and no CANNOT_READ.

The script only sends GET requests. It never prints or stores secret values: for secrets and
variables it records names only.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

DEFAULT_REPO = "factory-senura-jayatunge/fineract-senura"
DEFAULT_REQUIRED_CHECKS = ["CI result", "Validate PR title", "Secret scan (gitleaks)"]
GITHUB_ACTIONS_APP_ID = 15368
RELEASE_TAG_SAMPLE = "refs/tags/1.99.0"
CODEQL_LANGUAGES = ("java-kotlin", "actions")
TOKEN_KINDS = {
    "ghp_": "classic personal access token",
    "github_pat_": "fine-grained personal access token",
    "gho_": "OAuth token (gh auth login)",
    "ghu_": "GitHub App user token (most settings are hidden from this kind of token)",
    "ghs_": "GitHub App installation token (most settings are hidden from this kind of token)",
}

PASS, FAIL, CANNOT_READ, INFO, MANUAL = "PASS", "FAIL", "CANNOT_READ", "INFO", "MANUAL"


class Response:
    def __init__(self, ok: bool, status: int | None, data: Any, message: str = ""):
        self.ok = ok
        self.status = status
        self.data = data
        self.message = message

    def describe(self) -> str:
        code = f"HTTP {self.status}" if self.status else "no HTTP status"
        return f"{code}: {self.message}".strip()


def _json_stream(text: str) -> list[Any]:
    """gh --paginate prints one JSON document per page, back to back."""
    decoder = json.JSONDecoder()
    docs, pos = [], 0
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return docs
        try:
            doc, pos = decoder.raw_decode(text, pos)
        except json.JSONDecodeError:
            return docs
        docs.append(doc)


def api(path: str, paginate: bool = False, list_key: str | None = None) -> Response:
    """GET a REST path with gh. Never sends fields, so gh never switches to POST."""
    args = ["gh", "api", "-H", "Accept: application/vnd.github+json", "-H", "X-GitHub-Api-Version: 2022-11-28"]
    if paginate:
        args.append("--paginate")
    args.append(path)
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired:
        return Response(False, None, None, "request timed out")
    docs = _json_stream(proc.stdout)
    if proc.returncode != 0:
        match = re.search(r"HTTP (\d{3})", proc.stderr)
        status = int(match.group(1)) if match else None
        message = ""
        if docs and isinstance(docs[0], dict):
            message = str(docs[0].get("message", ""))
        if not message:
            message = proc.stderr.strip().splitlines()[0] if proc.stderr.strip() else "gh api failed"
        return Response(False, status, None, message)
    if not docs:
        return Response(True, 204, None)
    if paginate:
        items: list[Any] = []
        for doc in docs:
            if list_key is not None and isinstance(doc, dict):
                items.extend(doc.get(list_key) or [])
            elif isinstance(doc, list):
                items.extend(doc)
            else:
                items.append(doc)
        return Response(True, 200, items)
    return Response(True, 200, docs[0])


class Report:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []

    def add(self, check_id: str, title: str, status: str, detail: str, evidence: Any = None, http: int | None = None) -> None:
        entry: dict[str, Any] = {"id": check_id, "title": title, "status": status, "detail": detail}
        if http is not None:
            entry["http_status"] = http
        if evidence is not None:
            entry["evidence"] = evidence
        self.checks.append(entry)
        print(f"{status:<11} {check_id:<44} {title}: {detail}", flush=True)

    def cannot_read(self, check_id: str, title: str, resp: Response, hint: str = "") -> None:
        detail = f"cannot read ({resp.describe()})"
        if hint:
            detail += f". {hint}"
        self.add(check_id, title, CANNOT_READ, detail, http=resp.status)


def token_kind() -> str:
    """Return only the kind of token gh uses. The token itself is never printed or stored."""
    try:
        proc = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return "unknown"
    token = proc.stdout.strip()
    for prefix, kind in TOKEN_KINDS.items():
        if token.startswith(prefix):
            return kind
    return "unknown" if not token else "unrecognised token format"


def ref_matches(conditions: dict[str, Any] | None, ref: str, default_branch: str) -> bool:
    ref_name = (conditions or {}).get("ref_name") or {}

    def matches(pattern: str) -> bool:
        if pattern == "~ALL":
            return True
        if pattern == "~DEFAULT_BRANCH":
            return ref == f"refs/heads/{default_branch}"
        return fnmatch.fnmatchcase(ref, pattern)

    return any(matches(p) for p in ref_name.get("include", [])) and not any(
        matches(p) for p in ref_name.get("exclude", [])
    )


def check_identity(rep: Report, owner: str) -> None:
    kind = token_kind()
    resp = api("/user")
    if not resp.ok:
        rep.cannot_read("token.identity", "Signed-in GitHub user", resp)
        return
    login = resp.data.get("login")
    if login == owner:
        rep.add("token.identity", "Signed-in GitHub user", PASS, f"{login} (repository owner), token kind: {kind}")
    else:
        rep.add(
            "token.identity",
            "Signed-in GitHub user",
            FAIL,
            f"signed in as {login}, expected the owner {owner}; token kind: {kind}",
        )
    tfa = resp.data.get("two_factor_authentication")
    if tfa is True:
        rep.add("account.2fa", "Two-factor authentication on the owner account", PASS, "enabled")
    elif tfa is False:
        rep.add("account.2fa", "Two-factor authentication on the owner account", FAIL, "disabled")
    else:
        # GitHub only returns this private field to some tokens. Its absence says nothing about 2FA,
        # so the owner's screenshot is the evidence; this never counts as a pass.
        rep.add(
            "account.2fa",
            "Two-factor authentication on the owner account",
            MANUAL,
            "field not returned to this token. Confirm 2FA with the screenshot from checklist step 10",
        )


def check_repo_settings(rep: Report, repo: dict[str, Any]) -> None:
    default_branch = repo.get("default_branch")
    rep.add(
        "repo.default_branch",
        "Default branch is develop",
        PASS if default_branch == "develop" else FAIL,
        f"default branch: {default_branch}",
    )
    squash, merge, rebase = repo.get("allow_squash_merge"), repo.get("allow_merge_commit"), repo.get("allow_rebase_merge")
    if None in (squash, merge, rebase):
        rep.add("repo.merge_methods", "Merge methods: squash and merge commit on, rebase off", CANNOT_READ, "merge settings not returned")
    else:
        ok = squash and merge and not rebase
        rep.add(
            "repo.merge_methods",
            "Merge methods: squash and merge commit on, rebase off",
            PASS if ok else FAIL,
            f"squash={squash}, merge commit={merge}, rebase={rebase}",
        )
    delete_branch = repo.get("delete_branch_on_merge")
    if delete_branch is None:
        rep.add("repo.delete_branch_on_merge", "Delete head branches after merge", CANNOT_READ, "setting not returned")
    else:
        rep.add(
            "repo.delete_branch_on_merge",
            "Delete head branches after merge",
            PASS if delete_branch else FAIL,
            f"delete_branch_on_merge={delete_branch}",
        )


def check_actions(rep: Report, r: str) -> None:
    enabled = None
    resp = api(f"/repos/{r}/actions/permissions")
    if not resp.ok:
        rep.cannot_read("actions.enabled", "GitHub Actions enabled", resp)
    else:
        data = resp.data
        enabled = data.get("enabled")
        rep.add(
            "actions.enabled",
            "GitHub Actions enabled",
            PASS if enabled else FAIL,
            f"enabled={enabled}, allowed_actions={data.get('allowed_actions')}",
            evidence=data,
        )
        pinning = data.get("sha_pinning_required")
        if pinning is None:
            rep.add("actions.sha_pinning", "Actions must be pinned to a full commit SHA", CANNOT_READ, "setting not returned")
        else:
            rep.add(
                "actions.sha_pinning",
                "Actions must be pinned to a full commit SHA",
                PASS if pinning else FAIL,
                f"sha_pinning_required={pinning}",
            )

    resp = api(f"/repos/{r}/actions/workflows", paginate=True, list_key="workflows")
    if not resp.ok:
        rep.cannot_read("actions.workflows_active", "All workflows active (none disabled)", resp)
    else:
        states = {w.get("path"): w.get("state") for w in resp.data}
        inactive = {p: s for p, s in states.items() if s != "active"}
        t = "All workflows active (none disabled)"
        if not states:
            rep.add("actions.workflows_active", t, FAIL, "GitHub lists no workflows (is Actions enabled?)")
        elif inactive:
            rep.add("actions.workflows_active", t, FAIL, f"{len(states)} workflows; not active: {inactive}", evidence=states)
        elif enabled is not True:
            # GitHub lists workflows as "active" even while Actions is turned off for the repository.
            rep.add(
                "actions.workflows_active",
                t,
                CANNOT_READ if enabled is None else FAIL,
                f"{len(states)} workflows listed as active, but Actions itself is "
                + ("not confirmed as enabled" if enabled is None else "disabled"),
                evidence=states,
            )
        else:
            rep.add("actions.workflows_active", t, PASS, f"{len(states)} workflows, all active", evidence=states)

    resp = api(f"/repos/{r}/actions/runs?per_page=1")
    if not resp.ok:
        rep.cannot_read("actions.recent_runs", "Most recent workflow run", resp)
    else:
        runs = resp.data.get("workflow_runs") or []
        latest = runs[0] if runs else {}
        rep.add(
            "actions.recent_runs",
            "Most recent workflow run",
            INFO,
            f"{resp.data.get('total_count', 0)} runs in total"
            + (f"; latest: {latest.get('name')} ({latest.get('event')}) {latest.get('conclusion') or latest.get('status')} at {latest.get('created_at')}" if latest else ""),
        )

    t = "Dependency Submission workflow last succeeded on develop"
    resp = api(f"/repos/{r}/actions/workflows/dependency-submission.yml/runs?branch=develop&status=completed&per_page=1")
    if resp.ok:
        runs = resp.data.get("workflow_runs") or []
        last = runs[0] if runs else {}
        detail = (
            f"latest completed run: {last.get('conclusion')} ({last.get('event')}) at {last.get('created_at')}, {last.get('html_url')}"
            if last
            else "no completed run on develop yet"
        )
        rep.add("actions.dependency_submission", t, PASS if last.get("conclusion") == "success" else FAIL, detail)
    elif resp.status == 404:
        rep.add("actions.dependency_submission", t, FAIL, "workflow not found on develop", http=404)
    else:
        rep.cannot_read("actions.dependency_submission", t, resp)

    resp = api(f"/repos/{r}/actions/permissions/workflow")
    if not resp.ok:
        rep.cannot_read("actions.default_token_read_only", "Default GITHUB_TOKEN permission is read-only", resp)
        rep.cannot_read("actions.cannot_approve_prs", "Actions cannot create or approve pull requests", resp)
    else:
        perm = resp.data.get("default_workflow_permissions")
        rep.add(
            "actions.default_token_read_only",
            "Default GITHUB_TOKEN permission is read-only",
            PASS if perm == "read" else FAIL,
            f"default_workflow_permissions={perm}",
        )
        approve = resp.data.get("can_approve_pull_request_reviews")
        rep.add(
            "actions.cannot_approve_prs",
            "Actions cannot create or approve pull requests",
            PASS if approve is False else FAIL,
            f"can_approve_pull_request_reviews={approve}",
        )

    resp = api(f"/repos/{r}/actions/permissions/fork-pr-contributor-approval")
    if not resp.ok:
        rep.cannot_read("actions.fork_pr_approval", "Fork pull request workflows need approval for all external contributors", resp)
    else:
        policy = resp.data.get("approval_policy")
        rep.add(
            "actions.fork_pr_approval",
            "Fork pull request workflows need approval for all external contributors",
            PASS if policy == "all_external_contributors" else FAIL,
            f"approval_policy={policy}",
        )

    resp = api(f"/repos/{r}/actions/permissions/artifact-and-log-retention")
    if not resp.ok:
        rep.cannot_read("actions.log_retention", "Artifact and log retention (days)", resp)
    else:
        rep.add("actions.log_retention", "Artifact and log retention (days)", INFO, f"{resp.data.get('days')} days; export run history before it expires")


def check_develop_ruleset(rep: Report, r: str, default_branch: str, required_checks: list[str]) -> None:
    ref = "refs/heads/develop"
    listing = api(f"/repos/{r}/rulesets?includes_parents=true&per_page=100", paginate=True)
    effective = api(f"/repos/{r}/rules/branches/develop?per_page=100", paginate=True)

    details: list[dict[str, Any]] = []
    detail_error: Response | None = None
    if listing.ok:
        for item in listing.data:
            if item.get("target") != "branch":
                continue
            resp = api(f"/repos/{r}/rulesets/{item['id']}")
            if not resp.ok:
                detail_error = resp
                continue
            if resp.data.get("enforcement") == "active" and ref_matches(resp.data.get("conditions"), ref, default_branch):
                details.append(resp.data)

    title = "An active ruleset protects develop"
    if not listing.ok:
        rep.cannot_read("ruleset.develop.active", title, listing)
    elif detail_error is not None and not details:
        rep.cannot_read("ruleset.develop.active", title, detail_error)
    else:
        names = [d.get("name") for d in details]
        rep.add("ruleset.develop.active", title, PASS if details else FAIL, f"active rulesets for develop: {names or 'none'}", evidence=details)

    title = "No one can bypass the develop rules"
    if not details:
        if listing.ok and detail_error is None:
            rep.add("ruleset.develop.no_bypass", title, FAIL, "no active ruleset for develop")
        else:
            rep.add("ruleset.develop.no_bypass", title, CANNOT_READ, "cannot read the ruleset details")
    elif any("bypass_actors" not in d for d in details):
        rep.add("ruleset.develop.no_bypass", title, CANNOT_READ, "bypass list not returned to this token (needs admin read)")
    else:
        actors = [a for d in details for a in d.get("bypass_actors") or []]
        rep.add(
            "ruleset.develop.no_bypass",
            title,
            PASS if not actors else FAIL,
            "bypass list is empty" if not actors else f"bypass actors: {actors}",
        )

    if not effective.ok:
        for check_id, t in [
            ("ruleset.develop.block_deletion", "Deleting develop is blocked"),
            ("ruleset.develop.block_force_push", "Force-pushing to develop is blocked"),
            ("ruleset.develop.require_pr", "Changes to develop need a pull request"),
            ("ruleset.develop.signed_commits", "Commits on develop must be signed"),
            ("ruleset.develop.status_checks", "Required status checks on develop"),
        ]:
            rep.cannot_read(check_id, t, effective)
        return

    rules: dict[str, list[dict[str, Any]]] = {}
    for rule in effective.data:
        rules.setdefault(rule.get("type"), []).append(rule)

    def present(check_id: str, t: str, rule_type: str) -> None:
        rep.add(check_id, t, PASS if rule_type in rules else FAIL, f"rule '{rule_type}' {'is' if rule_type in rules else 'is not'} in effect")

    present("ruleset.develop.block_deletion", "Deleting develop is blocked", "deletion")
    present("ruleset.develop.block_force_push", "Force-pushing to develop is blocked", "non_fast_forward")
    present("ruleset.develop.signed_commits", "Commits on develop must be signed", "required_signatures")

    t = "Changes to develop need a pull request"
    if "pull_request" not in rules:
        rep.add("ruleset.develop.require_pr", t, FAIL, "rule 'pull_request' is not in effect")
    else:
        params = rules["pull_request"][0].get("parameters") or {}
        approvals = params.get("required_approving_review_count")
        methods = params.get("allowed_merge_methods")
        detail = f"required approvals={approvals} (0 is the documented single-maintainer exception)"
        status = PASS
        if methods is not None:
            detail += f", allowed merge methods={methods}"
            if "rebase" in methods or "squash" not in methods or "merge" not in methods:
                status = FAIL
                detail += " (expected squash and merge, not rebase)"
        rep.add("ruleset.develop.require_pr", t, status, detail, evidence=params)

    t = "Conversations must be resolved before merging to develop"
    if "pull_request" not in rules:
        rep.add("ruleset.develop.conversation_resolution", t, FAIL, "rule 'pull_request' is not in effect")
    else:
        resolved = [(r.get("parameters") or {}).get("required_review_thread_resolution") for r in rules["pull_request"]]
        rep.add(
            "ruleset.develop.conversation_resolution",
            t,
            PASS if any(v is True for v in resolved) else FAIL,
            f"required_review_thread_resolution={resolved}",
        )

    t = "Required status checks on develop"
    if "required_status_checks" not in rules:
        rep.add("ruleset.develop.status_checks", t, FAIL, "rule 'required_status_checks' is not in effect")
    else:
        configured = []
        for rule in rules["required_status_checks"]:
            for item in (rule.get("parameters") or {}).get("required_status_checks") or []:
                configured.append(item)
        names = {c.get("context") for c in configured}
        missing = [c for c in required_checks if c not in names]
        # A required check with no integration accepts a status from any app or token that can
        # write commit statuses, so each one must be bound to GitHub Actions.
        not_actions = sorted(
            {c.get("context") for c in configured if c.get("context") in required_checks and c.get("integration_id") != GITHUB_ACTIONS_APP_ID}
        )
        detail = f"required: {sorted(n for n in names if n)}"
        if missing:
            detail += f"; missing: {missing}"
        if not_actions:
            detail += f"; not bound to GitHub Actions (any source could satisfy them): {not_actions}"
        rep.add("ruleset.develop.status_checks", t, PASS if not missing and not not_actions else FAIL, detail, evidence=configured)


TAG_RULES = ("deletion", "update", "non_fast_forward")


def check_tag_ruleset(rep: Report, r: str, default_branch: str) -> None:
    t = "Release tags (1.*) cannot be deleted, updated or force-pushed"
    tb = "No one can bypass the release tag rules"
    listing = api(f"/repos/{r}/rulesets?includes_parents=true&per_page=100", paginate=True)
    if not listing.ok:
        rep.cannot_read("ruleset.tags", t, listing)
        rep.cannot_read("ruleset.tags.no_bypass", tb, listing)
        return
    found: list[dict[str, Any]] = []
    for item in listing.data:
        if item.get("target") != "tag":
            continue
        resp = api(f"/repos/{r}/rulesets/{item['id']}")
        if not resp.ok:
            rep.cannot_read("ruleset.tags", t, resp)
            rep.cannot_read("ruleset.tags.no_bypass", tb, resp)
            return
        if resp.data.get("enforcement") == "active" and ref_matches(resp.data.get("conditions"), RELEASE_TAG_SAMPLE, default_branch):
            found.append(resp.data)
    types = {rule.get("type") for d in found for rule in d.get("rules") or []}
    missing = [x for x in TAG_RULES if x not in types]
    rep.add(
        "ruleset.tags",
        t,
        PASS if not missing else FAIL,
        f"active tag rulesets matching 1.*: {[d.get('name') for d in found] or 'none'}; rules: {sorted(types) or 'none'}"
        + (f"; missing: {missing}" if missing else ""),
    )
    if not found:
        rep.add("ruleset.tags.no_bypass", tb, FAIL, "no active tag ruleset matching 1.*")
    elif any("bypass_actors" not in d for d in found):
        rep.add("ruleset.tags.no_bypass", tb, CANNOT_READ, "bypass list not returned to this token (needs admin read)")
    else:
        actors = [a for d in found for a in d.get("bypass_actors") or []]
        rep.add("ruleset.tags.no_bypass", tb, PASS if not actors else FAIL, "bypass list is empty" if not actors else f"bypass actors: {actors}")


def check_security(rep: Report, r: str, repo: dict[str, Any]) -> None:
    resp = api(f"/repos/{r}/dependency-graph/sbom")
    t = "Dependency graph enabled"
    if resp.ok:
        packages = ((resp.data or {}).get("sbom") or {}).get("packages") or []
        maven = 0
        for pkg in packages:
            refs = pkg.get("externalRefs") or []
            if any(str(x.get("referenceLocator", "")).startswith("pkg:maven/") for x in refs):
                maven += 1
        # GitHub cannot read Fineract's Gradle build on its own; Java packages only appear once
        # the dependency-submission workflow has submitted the resolved graph.
        rep.add(
            "security.dependency_graph",
            t + ", with the Java (Maven) dependencies",
            PASS if maven else FAIL,
            f"SBOM lists {len(packages)} packages, {maven} of them Java (pkg:maven)"
            + ("" if maven else "; run the Dependency Submission workflow on develop"),
        )
    elif resp.status == 404:
        rep.add("security.dependency_graph", t, FAIL, f"not enabled ({resp.describe()})", http=404)
    else:
        rep.cannot_read("security.dependency_graph", t, resp)

    resp = api(f"/repos/{r}/vulnerability-alerts")
    t = "Dependabot alerts enabled"
    if resp.ok:
        rep.add("security.dependabot_alerts", t, PASS, "enabled")
    elif resp.status == 404:
        rep.add("security.dependabot_alerts", t, FAIL, "disabled (HTTP 404)", http=404)
    else:
        rep.cannot_read("security.dependabot_alerts", t, resp)

    resp = api(f"/repos/{r}/automated-security-fixes")
    t = "Dependabot security updates enabled"
    if resp.ok:
        enabled, paused = resp.data.get("enabled"), resp.data.get("paused")
        rep.add("security.dependabot_security_updates", t, PASS if enabled and not paused else FAIL, f"enabled={enabled}, paused={paused}")
    elif resp.status == 404:
        rep.add("security.dependabot_security_updates", t, FAIL, "disabled (HTTP 404)", http=404)
    else:
        rep.cannot_read("security.dependabot_security_updates", t, resp)

    saa = repo.get("security_and_analysis")
    for check_id, key, t in [
        ("security.secret_scanning", "secret_scanning", "Secret scanning enabled"),
        ("security.push_protection", "secret_scanning_push_protection", "Secret scanning push protection enabled"),
    ]:
        if not isinstance(saa, dict) or key not in saa:
            rep.add(check_id, t, CANNOT_READ, "cannot read (security_and_analysis not returned to this token; needs admin access)")
        else:
            status = (saa.get(key) or {}).get("status")
            rep.add(check_id, t, PASS if status == "enabled" else FAIL, f"status={status}")

    resp = api(f"/repos/{r}/code-scanning/default-setup")
    t = "CodeQL default setup configured"
    if resp.ok:
        state, langs = resp.data.get("state"), resp.data.get("languages") or []
        missing = [x for x in CODEQL_LANGUAGES if x not in langs]
        rep.add(
            "security.codeql_default_setup",
            t + f" for {', '.join(CODEQL_LANGUAGES)}",
            PASS if state == "configured" and not missing else FAIL,
            f"state={state}, languages={langs}" + (f"; missing: {missing}" if missing else ""),
            evidence=resp.data,
        )
    elif resp.status == 404:
        rep.add("security.codeql_default_setup", t, FAIL, f"not available ({resp.describe()})", http=404)
    else:
        rep.cannot_read("security.codeql_default_setup", t, resp)

    resp = api(f"/repos/{r}/private-vulnerability-reporting")
    t = "Private vulnerability reporting enabled"
    if resp.ok:
        enabled = resp.data.get("enabled")
        rep.add("security.private_vulnerability_reporting", t, PASS if enabled else FAIL, f"enabled={enabled}")
    else:
        rep.cannot_read("security.private_vulnerability_reporting", t, resp)


def check_repo_files(rep: Report, r: str) -> None:
    t = "CODEOWNERS on develop is valid"
    resp = api(f"/repos/{r}/codeowners/errors?ref=develop")
    if resp.ok:
        errors = resp.data.get("errors") or []
        rep.add("repo.codeowners", t, PASS if not errors else FAIL, "no errors" if not errors else f"{len(errors)} errors", evidence=errors or None)
    elif resp.status == 404:
        rep.add("repo.codeowners", t, FAIL, "no CODEOWNERS file on develop", http=404)
    else:
        rep.cannot_read("repo.codeowners", t, resp)

    t = "Dependabot version updates cover Gradle"
    resp = api(f"/repos/{r}/contents/.github/dependabot.yml?ref=develop")
    if resp.ok:
        try:
            content = base64.b64decode(resp.data.get("content", "")).decode("utf-8")
        except ValueError:
            content = ""
        has_gradle = re.search(r"package-ecosystem:\s*[\"']?gradle[\"']?", content) is not None
        rep.add("repo.dependabot_gradle", t, PASS if has_gradle else FAIL, "gradle entry found" if has_gradle else "no gradle entry in .github/dependabot.yml")
    elif resp.status == 404:
        rep.add("repo.dependabot_gradle", t, FAIL, "no .github/dependabot.yml on develop", http=404)
    else:
        rep.cannot_read("repo.dependabot_gradle", t, resp)


def check_access(rep: Report, r: str, owner: str, allowed: set[str]) -> None:
    t = "Collaborators are only the approved people"
    resp = api(f"/repos/{r}/collaborators?affiliation=all&per_page=100", paginate=True)
    if resp.ok:
        people = {c.get("login"): c.get("role_name") for c in resp.data}
        extra = sorted(set(people) - allowed - {owner})
        rep.add(
            "access.collaborators",
            t,
            PASS if not extra else FAIL,
            f"{people}" + (f"; not on the approved list: {extra}" if extra else ""),
            evidence=people,
        )
    else:
        rep.cannot_read("access.collaborators", t, resp)

    t = "No pending collaborator invitations"
    resp = api(f"/repos/{r}/invitations?per_page=100", paginate=True)
    if resp.ok:
        invited = [(i.get("invitee") or {}).get("login") for i in resp.data]
        rep.add("access.invitations", t, PASS if not invited else FAIL, f"pending: {invited or 'none'}")
    else:
        rep.cannot_read("access.invitations", t, resp)

    t = "Deploy keys: none with write access"
    resp = api(f"/repos/{r}/keys?per_page=100", paginate=True)
    if resp.ok:
        keys = [{"title": k.get("title"), "read_only": k.get("read_only"), "created_at": k.get("created_at")} for k in resp.data]
        writable = [k for k in keys if not k["read_only"]]
        if writable:
            rep.add("access.deploy_keys", t, FAIL, f"write-enabled deploy keys: {[k['title'] for k in writable]}", evidence=keys)
        elif keys:
            rep.add("access.deploy_keys", t, INFO, f"read-only deploy keys to review: {[k['title'] for k in keys]}", evidence=keys)
        else:
            rep.add("access.deploy_keys", t, PASS, "no deploy keys")
    else:
        rep.cannot_read("access.deploy_keys", t, resp)

    t = "Webhooks"
    resp = api(f"/repos/{r}/hooks?per_page=100", paginate=True)
    if resp.ok:
        hooks = []
        for h in resp.data:
            url = (h.get("config") or {}).get("url") or ""
            host = re.sub(r"^(\w+://[^/?#]+).*$", r"\1", url)
            hooks.append({"id": h.get("id"), "active": h.get("active"), "events": h.get("events"), "target": host})
        rep.add("access.webhooks", t, PASS if not hooks else INFO, "no webhooks" if not hooks else f"webhooks to review: {[h['target'] for h in hooks]}", evidence=hooks or None)
    else:
        rep.cannot_read("access.webhooks", t, resp)

    t = "Actions secrets (names only); no Docker Hub credentials"
    resp = api(f"/repos/{r}/actions/secrets?per_page=100", paginate=True, list_key="secrets")
    if resp.ok:
        names = [s.get("name") for s in resp.data]
        docker = [n for n in names if n and n.upper().startswith("DOCKERHUB")]
        if docker:
            rep.add("access.actions_secrets", t, FAIL, f"Docker Hub secrets still present (publishing is disabled): {docker}", evidence=names)
        else:
            rep.add("access.actions_secrets", t, PASS if not names else INFO, f"secret names: {names or 'none'}", evidence=names)
    else:
        rep.cannot_read("access.actions_secrets", t, resp)

    for check_id, path, key, t in [
        ("access.dependabot_secrets", f"/repos/{r}/dependabot/secrets?per_page=100", "secrets", "Dependabot secrets (names only)"),
        ("access.actions_variables", f"/repos/{r}/actions/variables?per_page=100", "variables", "Actions variables (names only)"),
        ("access.environments", f"/repos/{r}/environments?per_page=100", "environments", "Deployment environments"),
    ]:
        resp = api(path, paginate=True, list_key=key)
        if resp.ok:
            names = [i.get("name") for i in resp.data]
            rep.add(check_id, t, INFO, f"{names or 'none'}", evidence=names)
        else:
            rep.cannot_read(check_id, t, resp)

    t = "GitHub Apps with access to the repository"
    resp = api("/user/installations?per_page=100", paginate=True, list_key="installations")
    if not resp.ok:
        rep.add(
            "access.github_apps",
            t,
            MANUAL,
            f"not readable with this token ({resp.describe()}). Review Settings > GitHub Apps and your account's "
            "Applications page by hand and keep a screenshot (checklist step 8)",
            http=resp.status,
        )
    else:
        apps = []
        for inst in resp.data:
            entry = {"app": inst.get("app_slug"), "repository_selection": inst.get("repository_selection"), "permissions": inst.get("permissions")}
            if inst.get("repository_selection") == "all":
                apps.append(entry)
                continue
            repos = api(f"/user/installations/{inst.get('id')}/repositories?per_page=100", paginate=True, list_key="repositories")
            if repos.ok and any(x.get("full_name") == r for x in repos.data):
                apps.append(entry)
        rep.add("access.github_apps", t, INFO, f"apps to review: {sorted({a['app'] for a in apps}) or 'none'}", evidence=apps)

    rep.add(
        "account.security_log",
        "Account security log exported",
        MANUAL,
        "GitHub has no API for a personal account's security log. Export it from Settings > Archives > Security log (checklist step 11)",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", default=DEFAULT_REPO, help=f"owner/name (default {DEFAULT_REPO})")
    parser.add_argument("--out-dir", default="compliance-output", help="directory for the JSON report (default ./compliance-output)")
    parser.add_argument(
        "--required-check",
        action="append",
        dest="required_checks",
        help="status check that develop must require; repeat for several (default: %s)" % ", ".join(DEFAULT_REQUIRED_CHECKS),
    )
    parser.add_argument("--allow-collaborator", action="append", default=[], help="login that may be a collaborator besides the owner; repeat as needed")
    args = parser.parse_args()

    if shutil.which("gh") is None:
        print("The GitHub CLI (gh) is not installed: https://cli.github.com/", file=sys.stderr)
        return 2

    started = dt.datetime.now(dt.timezone.utc)
    print(f"GitHub settings verification for {args.repo} at {started.isoformat(timespec='seconds')}")
    if os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"):
        print("Note: GH_TOKEN or GITHUB_TOKEN is set, so gh uses that token instead of your gh login.")
    print()

    rep = Report()
    repo_resp = api(f"/repos/{args.repo}")
    if not repo_resp.ok:
        rep.cannot_read("repo.read", "Read the repository", repo_resp)
        repo: dict[str, Any] = {}
        owner = args.repo.split("/")[0]
    else:
        repo = repo_resp.data
        owner = (repo.get("owner") or {}).get("login") or args.repo.split("/")[0]

    check_identity(rep, owner)
    if repo:
        check_repo_settings(rep, repo)
    default_branch = repo.get("default_branch") or "develop"
    check_actions(rep, args.repo)
    check_develop_ruleset(rep, args.repo, default_branch, args.required_checks or DEFAULT_REQUIRED_CHECKS)
    check_tag_ruleset(rep, args.repo, default_branch)
    check_security(rep, args.repo, repo)
    check_repo_files(rep, args.repo)
    check_access(rep, args.repo, owner, set(args.allow_collaborator))

    counts: dict[str, int] = {}
    for c in rep.checks:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    overall = PASS if counts.get(FAIL, 0) == 0 and counts.get(CANNOT_READ, 0) == 0 else FAIL

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = started.strftime("%Y%m%dT%H%M%SZ")
    out_file = out_dir / f"github-settings-{args.repo.replace('/', '_')}-{stamp}.json"
    report = {
        "generated_at": started.isoformat(timespec="seconds"),
        "repository": args.repo,
        "script": "scripts/compliance/verify-github-settings.py",
        "token_kind": token_kind(),
        "overall": overall,
        "counts": counts,
        "checks": rep.checks,
    }
    out_file.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print()
    print("Summary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"Overall: {overall} (MANUAL and INFO lines need a person to review them; they do not count as passes)")
    print(f"Report: {out_file}")
    return 0 if overall == PASS else 1


if __name__ == "__main__":
    sys.exit(main())
