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
"""Read-only export of the GitHub records auditors ask for, into a dated folder (and a zip).

Exports: repository settings, collaborators and invitations, rulesets and branch protection,
Actions settings and run history, merged pull requests with author, reviews and checks,
commits on develop that did not come from a pull request of this repository, Dependabot,
code scanning and secret scanning alerts with summaries, private vulnerability reporting and
security advisories, deploy keys, webhooks, secret and variable names, releases and tags.

Run it with your own GitHub login (gh auth login as the repository owner, or a classic
personal access token). With a GitHub App token many endpoints return 403: those are listed as
"cannot_read" in MANIFEST.json and the script exits with code 1, so a partial export is never
mistaken for a complete one.

The script only reads (REST GET requests and GraphQL queries). It never stores secret values:
secret scanning alerts are exported without the secret, secrets and variables by name only, and
webhooks by target host only.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

DEFAULT_REPO = "factory-senura-jayatunge/fineract-senura"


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


def _run(args: list[str]) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return 1, "", "request timed out"
    return proc.returncode, proc.stdout, proc.stderr


def _failure(stdout_docs: list[Any], stderr: str) -> Response:
    match = re.search(r"HTTP (\d{3})", stderr)
    status = int(match.group(1)) if match else None
    message = ""
    if stdout_docs and isinstance(stdout_docs[0], dict):
        doc = stdout_docs[0]
        message = str(doc.get("message") or "")
        if not message and doc.get("errors"):
            message = "; ".join(str(e.get("message", e)) for e in doc["errors"])
    if not message:
        message = stderr.strip().splitlines()[0] if stderr.strip() else "gh api failed"
    return Response(False, status, None, message)


def api(path: str, paginate: bool = False, list_key: str | None = None) -> Response:
    """GET a REST path with gh. Never sends fields, so gh never switches to POST."""
    args = ["gh", "api", "-H", "Accept: application/vnd.github+json", "-H", "X-GitHub-Api-Version: 2022-11-28"]
    if paginate:
        args.append("--paginate")
    args.append(path)
    code, out, err = _run(args)
    docs = _json_stream(out)
    if code != 0:
        return _failure(docs, err)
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


def graphql(query: str, variables: dict[str, str | None]) -> Response:
    if re.search(r"\bmutation\b", query):
        raise ValueError("only GraphQL queries are allowed")
    args = ["gh", "api", "graphql", "-f", f"query={query}"]
    for key, value in variables.items():
        if value is not None:
            args += ["-f", f"{key}={value}"]
    code, out, err = _run(args)
    docs = _json_stream(out)
    if code != 0 or not docs or docs[0].get("errors"):
        return _failure(docs, err)
    return Response(True, 200, docs[0].get("data"))


class Exporter:
    def __init__(self, folder: Path):
        self.folder = folder
        self.files: list[dict[str, Any]] = []

    def save(self, name: str, data: Any, source: str, note: str = "") -> None:
        path = self.folder / name
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        self._record(name, "ok", source, data, note)

    def save_csv(self, name: str, rows: list[dict[str, Any]], fields: list[str], source: str) -> None:
        path = self.folder / name
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
        self._record(name, "ok", source, rows)

    def unreadable(self, name: str, source: str, resp: Response, not_found_means: str = "") -> None:
        if resp.status == 404 and not_found_means:
            status = "not_found"
        elif resp.status in (403, 404) and re.search(r"\b(is|are) disabled\b", resp.message):
            # GitHub's definite answer that a feature is off, not a permission problem.
            status = "not_enabled"
        else:
            status = "cannot_read"
        note = f"{resp.describe()}" + (f" ({not_found_means})" if status == "not_found" else "")
        self.files.append({"file": None, "intended_file": name, "status": status, "source": source, "note": note})
        label = {"not_found": "NOT FOUND", "not_enabled": "NOT ENABLED"}.get(status, "CANNOT READ")
        print(f"{label:<12} {name:<44} {note}", flush=True)

    def _record(self, name: str, status: str, source: str, data: Any, note: str = "") -> None:
        digest = hashlib.sha256((self.folder / name).read_bytes()).hexdigest()
        records = len(data) if isinstance(data, list) else None
        self.files.append({"file": name, "status": status, "source": source, "records": records, "sha256": digest, "note": note})
        print(f"{'OK':<12} {name:<44} {'' if records is None else f'{records} records'} {note}".rstrip(), flush=True)

    def fetch(self, name: str, path: str, transform=None, paginate: bool = False, list_key: str | None = None, not_found_means: str = "") -> Any:
        resp = api(path, paginate=paginate, list_key=list_key)
        if not resp.ok:
            self.unreadable(name, f"GET {path}", resp, not_found_means)
            return None
        data = transform(resp.data) if transform else resp.data
        self.save(name, data, f"GET {path}")
        return data


def pick(obj: dict[str, Any] | None, *keys: str) -> dict[str, Any]:
    obj = obj or {}
    return {k: obj.get(k) for k in keys}


def count_by(items: list[dict[str, Any]], *keys: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        label = " / ".join(str(item.get(k)) for k in keys)
        counts[label] = counts.get(label, 0) + 1
    return dict(sorted(counts.items()))


PR_QUERY = """
query($owner: String!, $name: String!, $base: String!, $cursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(first: 25, after: $cursor, baseRefName: $base, orderBy: {field: CREATED_AT, direction: ASC}) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number title url state createdAt mergedAt closedAt body reviewDecision
        author { login }
        mergedBy { login }
        baseRefName headRefName isCrossRepository
        baseRepository { nameWithOwner }
        headRepository { nameWithOwner }
        mergeCommit { oid parents { totalCount } signature { isValid state } }
        reviews(first: 50) { nodes { author { login } state submittedAt } }
        commits(last: 1) {
          totalCount
          nodes { commit { oid statusCheckRollup { state contexts(first: 100) { nodes {
            __typename
            ... on CheckRun { name status conclusion completedAt checkSuite { workflowRun { workflow { name } } } }
            ... on StatusContext { context state createdAt }
          } } } } }
        }
      }
    }
  }
}
"""

HISTORY_QUERY = """
query($owner: String!, $name: String!, $ref: String!, $since: GitTimestamp, $cursor: String) {
  repository(owner: $owner, name: $name) {
    ref(qualifiedName: $ref) {
      target {
        ... on Commit {
          history(first: 50, after: $cursor, since: $since) {
            pageInfo { hasNextPage endCursor }
            nodes {
              oid committedDate messageHeadline url
              author { name user { login } }
              committer { name user { login } }
              parents { totalCount }
              signature { isValid state signer { login } }
              associatedPullRequests(first: 10) {
                nodes { number merged url baseRefName baseRepository { nameWithOwner } }
              }
            }
          }
        }
      }
    }
  }
}
"""


def export_pull_requests(ex: Exporter, owner: str, name: str, base: str, since: str) -> None:
    nodes: list[dict[str, Any]] = []
    cursor = None
    while True:
        resp = graphql(PR_QUERY, {"owner": owner, "name": name, "base": base, "cursor": cursor})
        if not resp.ok:
            ex.unreadable("pull-requests.json", "GraphQL repository.pullRequests", resp)
            return
        page = resp.data["repository"]["pullRequests"]
        nodes.extend(page["nodes"])
        if not page["pageInfo"]["hasNextPage"]:
            break
        cursor = page["pageInfo"]["endCursor"]

    prs = []
    for n in nodes:
        if max(n.get("createdAt") or "", n.get("mergedAt") or "", n.get("closedAt") or "") < since:
            continue
        head = (n.get("commits") or {}).get("nodes") or []
        rollup = (head[0]["commit"].get("statusCheckRollup") if head else None) or {}
        checks = []
        for c in ((rollup.get("contexts") or {}).get("nodes") or []):
            if c.get("__typename") == "CheckRun":
                workflow = (((c.get("checkSuite") or {}).get("workflowRun") or {}).get("workflow") or {}).get("name")
                checks.append({"name": c.get("name"), "workflow": workflow, "conclusion": c.get("conclusion"), "status": c.get("status")})
            else:
                checks.append({"name": c.get("context"), "workflow": None, "conclusion": c.get("state"), "status": None})
        body = n.get("body") or ""
        merge_commit = n.get("mergeCommit") or {}
        parents = (merge_commit.get("parents") or {}).get("totalCount")
        prs.append(
            {
                "number": n["number"],
                "title": n["title"],
                "url": n["url"],
                "state": n["state"],
                "author": (n.get("author") or {}).get("login"),
                "created_at": n.get("createdAt"),
                "merged_at": n.get("mergedAt"),
                "merged_by": (n.get("mergedBy") or {}).get("login"),
                "closed_at": n.get("closedAt"),
                "base": f"{(n.get('baseRepository') or {}).get('nameWithOwner')}:{n.get('baseRefName')}",
                "head": f"{(n.get('headRepository') or {}).get('nameWithOwner')}:{n.get('headRefName')}",
                "merge_commit": merge_commit.get("oid"),
                "merge_method": None if not merge_commit else ("merge commit" if parents == 2 else "squash or rebase"),
                "merge_commit_signature_valid": (merge_commit.get("signature") or {}).get("isValid"),
                "commits": (n.get("commits") or {}).get("totalCount"),
                "review_decision": n.get("reviewDecision"),
                "reviews": [
                    {"author": (r.get("author") or {}).get("login"), "state": r.get("state"), "submitted_at": r.get("submittedAt")}
                    for r in ((n.get("reviews") or {}).get("nodes") or [])
                ],
                "checks_overall": rollup.get("state"),
                "checks": checks,
                "self_review_boxes_ticked": len(re.findall(r"^\s*[-*] \[[xX]\]", body, re.M)),
                "self_review_boxes_total": len(re.findall(r"^\s*[-*] \[[ xX]\]", body, re.M)),
                "body": body,
            }
        )
    ex.save("pull-requests.json", prs, "GraphQL repository.pullRequests", f"base {base}, since {since}")
    rows = []
    for p in prs:
        if not p["merged_at"]:
            continue
        failing = [c["name"] for c in p["checks"] if c["conclusion"] not in ("SUCCESS", "NEUTRAL", "SKIPPED", "success")]
        rows.append(
            {
                **{k: p[k] for k in ("number", "title", "author", "created_at", "merged_at", "merged_by", "merge_method", "merge_commit", "checks_overall")},
                "approvals": sum(1 for r in p["reviews"] if r["state"] == "APPROVED"),
                "reviewers": ";".join(sorted({r["author"] or "" for r in p["reviews"]})),
                "checks_not_successful": ";".join(n or "" for n in failing),
                "self_review": f"{p['self_review_boxes_ticked']}/{p['self_review_boxes_total']}",
                "url": p["url"],
            }
        )
    ex.save_csv(
        "merged-pull-requests.csv",
        rows,
        ["number", "title", "author", "created_at", "merged_at", "merged_by", "merge_method", "merge_commit", "approvals", "reviewers",
         "checks_overall", "checks_not_successful", "self_review", "url"],
        "derived from pull-requests.json",
    )


def export_develop_commits(ex: Exporter, repo: str, owner: str, name: str, branch: str, since: str, baseline: str | None) -> None:
    nodes: list[dict[str, Any]] = []
    cursor = None
    while True:
        resp = graphql(HISTORY_QUERY, {"owner": owner, "name": name, "ref": f"refs/heads/{branch}", "since": since, "cursor": cursor})
        if not resp.ok:
            ex.unreadable(f"{branch}-commits.json", "GraphQL ref.history", resp)
            return
        ref = resp.data["repository"]["ref"]
        if ref is None:
            ex.unreadable(f"{branch}-commits.json", "GraphQL ref.history", Response(False, 404, None, f"branch {branch} not found"))
            return
        page = ref["target"]["history"]
        nodes.extend(page["nodes"])
        if not page["pageInfo"]["hasNextPage"]:
            break
        cursor = page["pageInfo"]["endCursor"]

    commits = []
    for n in nodes:
        # Only pull requests merged into this repository's branch count. GitHub also associates
        # upstream (apache/fineract) pull requests with upstream commits.
        prs = [
            p for p in ((n.get("associatedPullRequests") or {}).get("nodes") or [])
            if p.get("merged") and (p.get("baseRepository") or {}).get("nameWithOwner") == repo and p.get("baseRefName") == branch
        ]
        sig = n.get("signature") or {}
        commits.append(
            {
                "sha": n["oid"],
                "committed_at": n["committedDate"],
                "headline": n["messageHeadline"],
                "author": ((n.get("author") or {}).get("user") or {}).get("login") or (n.get("author") or {}).get("name"),
                "committer": ((n.get("committer") or {}).get("user") or {}).get("login") or (n.get("committer") or {}).get("name"),
                "parents": (n.get("parents") or {}).get("totalCount"),
                "signature_valid": sig.get("isValid"),
                "signature_state": sig.get("state"),
                "pull_requests": [p["number"] for p in prs],
                "from_pull_request": bool(prs),
                "before_baseline": False,
                "url": n.get("url"),
            }
        )

    if baseline:
        for c in commits:
            if c["from_pull_request"]:
                continue
            resp = api(f"/repos/{repo}/compare/{c['sha']}...{baseline}")
            if resp.ok and resp.data.get("status") in ("ahead", "identical"):
                c["before_baseline"] = True

    ex.save(f"{branch}-commits.json", commits, "GraphQL ref.history", f"since {since}" + (f", baseline {baseline}" if baseline else ""))
    exceptions = [c for c in commits if not c["from_pull_request"] and not c["before_baseline"]]
    ex.save_csv(
        f"{branch}-commits-not-from-pr.csv",
        exceptions,
        ["sha", "committed_at", "headline", "author", "committer", "parents", "signature_valid", "url"],
        f"derived from {branch}-commits.json",
    )


def export_alerts(ex: Exporter, r: str) -> dict[str, Any]:
    summary: dict[str, Any] = {}

    def dependabot(items):
        return [
            {
                "number": a.get("number"),
                "state": a.get("state"),
                "severity": (a.get("security_advisory") or {}).get("severity"),
                "package": ((a.get("dependency") or {}).get("package") or {}).get("name"),
                "ecosystem": ((a.get("dependency") or {}).get("package") or {}).get("ecosystem"),
                "manifest": (a.get("dependency") or {}).get("manifest_path"),
                "scope": (a.get("dependency") or {}).get("scope"),
                "ghsa_id": (a.get("security_advisory") or {}).get("ghsa_id"),
                "cve_id": (a.get("security_advisory") or {}).get("cve_id"),
                "patched_version": ((a.get("security_vulnerability") or {}).get("first_patched_version") or {}).get("identifier"),
                **pick(a, "created_at", "updated_at", "fixed_at", "dismissed_at", "dismissed_reason", "dismissed_comment", "auto_dismissed_at", "html_url"),
                "dismissed_by": (a.get("dismissed_by") or {}).get("login"),
            }
            for a in items
        ]

    data = ex.fetch("dependabot-alerts.json", f"/repos/{r}/dependabot/alerts?per_page=100", dependabot, paginate=True)
    if data is not None:
        summary["dependabot_alerts"] = count_by(data, "state", "severity")

    def code_scanning(items):
        return [
            {
                "number": a.get("number"),
                "state": a.get("state"),
                "rule": (a.get("rule") or {}).get("id"),
                "severity": (a.get("rule") or {}).get("severity"),
                "security_severity": (a.get("rule") or {}).get("security_severity_level"),
                "tool": (a.get("tool") or {}).get("name"),
                "path": (((a.get("most_recent_instance") or {}).get("location")) or {}).get("path"),
                **pick(a, "created_at", "updated_at", "fixed_at", "dismissed_at", "dismissed_reason", "dismissed_comment", "html_url"),
                "dismissed_by": (a.get("dismissed_by") or {}).get("login"),
            }
            for a in items
        ]

    data = ex.fetch(
        "code-scanning-alerts.json",
        f"/repos/{r}/code-scanning/alerts?per_page=100",
        code_scanning,
        paginate=True,
        not_found_means="code scanning is not set up or has no analysis yet",
    )
    if data is not None:
        summary["code_scanning_alerts"] = count_by(data, "state", "security_severity")

    def secret_scanning(items):
        # The "secret" field holds the leaked value and is deliberately left out.
        return [
            {
                **pick(a, "number", "state", "secret_type", "secret_type_display_name", "validity", "created_at", "updated_at",
                       "resolved_at", "resolution", "resolution_comment", "push_protection_bypassed", "push_protection_bypassed_at",
                       "publicly_leaked", "html_url"),
                "resolved_by": (a.get("resolved_by") or {}).get("login"),
                "push_protection_bypassed_by": (a.get("push_protection_bypassed_by") or {}).get("login"),
            }
            for a in items
        ]

    data = ex.fetch(
        "secret-scanning-alerts.json",
        f"/repos/{r}/secret-scanning/alerts?per_page=100",
        secret_scanning,
        paginate=True,
        not_found_means="secret scanning is disabled",
    )
    if data is not None:
        summary["secret_scanning_alerts"] = count_by(data, "state", "resolution")
        summary["secret_scanning_push_protection_bypasses"] = sum(1 for a in data if a.get("push_protection_bypassed"))

    ex.fetch("code-scanning-default-setup.json", f"/repos/{r}/code-scanning/default-setup", not_found_means="code scanning is not available")
    pvr = ex.fetch("private-vulnerability-reporting.json", f"/repos/{r}/private-vulnerability-reporting")
    if pvr is not None:
        summary["private_vulnerability_reporting"] = pvr.get("enabled")

    resp = api(f"/repos/{r}/vulnerability-alerts")
    if resp.ok:
        ex.save("dependabot-alerts-enabled.json", {"enabled": True}, f"GET /repos/{r}/vulnerability-alerts", "HTTP 204 means enabled")
    elif resp.status == 404:
        ex.save("dependabot-alerts-enabled.json", {"enabled": False}, f"GET /repos/{r}/vulnerability-alerts", "HTTP 404 means disabled")
    else:
        ex.unreadable("dependabot-alerts-enabled.json", f"GET /repos/{r}/vulnerability-alerts", resp)
    ex.fetch("dependabot-security-updates.json", f"/repos/{r}/automated-security-fixes", not_found_means="disabled")

    ex.fetch(
        "security-advisories.json",
        f"/repos/{r}/security-advisories?per_page=100",
        lambda items: [
            pick(a, "ghsa_id", "cve_id", "state", "severity", "summary", "created_at", "updated_at", "published_at", "closed_at", "html_url")
            for a in items
        ],
        paginate=True,
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", default=DEFAULT_REPO, help=f"owner/name (default {DEFAULT_REPO})")
    parser.add_argument("--out-dir", default="compliance-output", help="parent directory for the dated export folder (default ./compliance-output)")
    parser.add_argument("--since", help="start of the period, YYYY-MM-DD (default: the date the repository was created)")
    parser.add_argument("--branch", default="develop", help="protected branch to report on (default develop)")
    parser.add_argument(
        "--baseline-sha",
        help="commit that was already on the branch when the period started (for example the commit the fork was created from); "
        "its ancestors are not reported as commits without a pull request",
    )
    parser.add_argument("--no-zip", action="store_true", help="do not create a zip of the export folder")
    args = parser.parse_args()

    if shutil.which("gh") is None:
        print("The GitHub CLI (gh) is not installed: https://cli.github.com/", file=sys.stderr)
        return 2

    started = dt.datetime.now(dt.timezone.utc)
    owner, name = args.repo.split("/", 1)
    repo_resp = api(f"/repos/{args.repo}")
    if not repo_resp.ok:
        print(f"Cannot read {args.repo}: {repo_resp.describe()}", file=sys.stderr)
        return 1
    repo = repo_resp.data
    since_date = args.since or (repo.get("created_at") or "1970-01-01")[:10]
    since = f"{since_date}T00:00:00Z"

    folder = Path(args.out_dir) / f"github-evidence-{name}-{started.strftime('%Y%m%dT%H%M%SZ')}"
    folder.mkdir(parents=True, exist_ok=False)
    print(f"Exporting {args.repo} (period from {since_date}) to {folder}")
    if os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"):
        print("Note: GH_TOKEN or GITHUB_TOKEN is set, so gh uses that token instead of your gh login.")
    print()

    ex = Exporter(folder)
    r = args.repo
    user = api("/user")
    login = user.data.get("login") if user.ok else None

    ex.save("repository.json", repo, f"GET /repos/{r}")

    # Access
    ex.fetch("collaborators.json", f"/repos/{r}/collaborators?affiliation=all&per_page=100",
             lambda items: [{"login": c.get("login"), "role": c.get("role_name"), "permissions": c.get("permissions")} for c in items], paginate=True)
    ex.fetch("collaborators-outside.json", f"/repos/{r}/collaborators?affiliation=outside&per_page=100",
             lambda items: [{"login": c.get("login"), "role": c.get("role_name")} for c in items], paginate=True)
    ex.fetch("invitations.json", f"/repos/{r}/invitations?per_page=100",
             lambda items: [{"invitee": (i.get("invitee") or {}).get("login"), "inviter": (i.get("inviter") or {}).get("login"),
                             "permissions": i.get("permissions"), "created_at": i.get("created_at")} for i in items], paginate=True)
    ex.fetch("deploy-keys.json", f"/repos/{r}/keys?per_page=100",
             lambda items: [pick(k, "id", "title", "read_only", "verified", "created_at", "last_used", "added_by") for k in items], paginate=True)
    ex.fetch("webhooks.json", f"/repos/{r}/hooks?per_page=100",
             lambda items: [{"id": h.get("id"), "active": h.get("active"), "events": h.get("events"),
                             "target": re.sub(r"^(\w+://[^/?#]+).*$", r"\1", (h.get("config") or {}).get("url") or ""),
                             "created_at": h.get("created_at"), "updated_at": h.get("updated_at")} for h in items], paginate=True)
    ex.fetch("actions-secrets.json", f"/repos/{r}/actions/secrets?per_page=100",
             lambda items: [pick(s, "name", "created_at", "updated_at") for s in items], paginate=True, list_key="secrets")
    ex.fetch("dependabot-secrets.json", f"/repos/{r}/dependabot/secrets?per_page=100",
             lambda items: [pick(s, "name", "created_at", "updated_at") for s in items], paginate=True, list_key="secrets")
    ex.fetch("actions-variables.json", f"/repos/{r}/actions/variables?per_page=100",
             lambda items: [pick(v, "name", "created_at", "updated_at") for v in items], paginate=True, list_key="variables")
    ex.fetch("environments.json", f"/repos/{r}/environments?per_page=100",
             lambda items: [{"name": e.get("name"), "protection_rules": [p.get("type") for p in e.get("protection_rules") or []],
                             "deployment_branch_policy": e.get("deployment_branch_policy")} for e in items], paginate=True, list_key="environments")

    # Branch rules
    rulesets = ex.fetch("rulesets.json", f"/repos/{r}/rulesets?includes_parents=true&per_page=100", paginate=True)
    if rulesets is not None:
        details, failed = [], None
        for item in rulesets:
            resp = api(f"/repos/{r}/rulesets/{item['id']}")
            if resp.ok:
                details.append(resp.data)
            else:
                failed = resp
        if failed is not None:
            ex.unreadable("ruleset-details.json", f"GET /repos/{r}/rulesets/{{id}}", failed)
        else:
            ex.save("ruleset-details.json", details, f"GET /repos/{r}/rulesets/{{id}}")
    ex.fetch(f"rules-effective-{args.branch}.json", f"/repos/{r}/rules/branches/{quote(args.branch)}?per_page=100", paginate=True)
    ex.fetch("branches.json", f"/repos/{r}/branches?per_page=100",
             lambda items: [{"name": b.get("name"), "protected": b.get("protected"), "sha": (b.get("commit") or {}).get("sha")} for b in items], paginate=True)
    ex.fetch(f"branch-{args.branch}.json", f"/repos/{r}/branches/{quote(args.branch)}")
    ex.fetch(f"branch-protection-classic-{args.branch}.json", f"/repos/{r}/branches/{quote(args.branch)}/protection",
             not_found_means="no classic branch protection; rulesets are used instead")

    # Actions
    ex.fetch("actions-permissions.json", f"/repos/{r}/actions/permissions")
    ex.fetch("actions-workflow-permissions.json", f"/repos/{r}/actions/permissions/workflow")
    ex.fetch("actions-fork-pr-approval.json", f"/repos/{r}/actions/permissions/fork-pr-contributor-approval")
    ex.fetch("actions-retention.json", f"/repos/{r}/actions/permissions/artifact-and-log-retention")
    ex.fetch("workflows.json", f"/repos/{r}/actions/workflows?per_page=100",
             lambda items: [pick(w, "id", "name", "path", "state", "created_at", "updated_at") for w in items], paginate=True, list_key="workflows")
    runs = ex.fetch(
        "actions-runs.json",
        f"/repos/{r}/actions/runs?per_page=100&created={quote('>=' + since_date)}",
        lambda items: [
            {
                **pick(w, "id", "name", "path", "event", "head_branch", "head_sha", "status", "conclusion", "run_number", "run_attempt",
                       "created_at", "updated_at", "run_started_at", "html_url"),
                "actor": (w.get("actor") or {}).get("login"),
                "triggering_actor": (w.get("triggering_actor") or {}).get("login"),
                "pull_requests": [p.get("number") for p in w.get("pull_requests") or []],
            }
            for w in items
        ],
        paginate=True,
        list_key="workflow_runs",
    )
    if runs is not None:
        ex.save_csv("actions-runs.csv", runs, ["id", "name", "event", "head_branch", "head_sha", "status", "conclusion", "actor",
                                               "created_at", "updated_at", "pull_requests", "html_url"], "derived from actions-runs.json")

    # Change management
    export_pull_requests(ex, owner, name, args.branch, since)
    export_develop_commits(ex, r, owner, name, args.branch, since, args.baseline_sha)

    # Vulnerability management
    alert_summary = export_alerts(ex, r)

    # Releases
    ex.fetch("tags.json", f"/repos/{r}/tags?per_page=100",
             lambda items: [{"name": t.get("name"), "sha": (t.get("commit") or {}).get("sha")} for t in items], paginate=True)
    ex.fetch("releases.json", f"/repos/{r}/releases?per_page=100",
             lambda items: [{**pick(x, "tag_name", "name", "draft", "prerelease", "created_at", "published_at", "html_url"),
                             "author": (x.get("author") or {}).get("login")} for x in items], paginate=True)

    unreadable = [f for f in ex.files if f["status"] == "cannot_read"]
    manifest = {
        "generated_at": started.isoformat(timespec="seconds"),
        "repository": r,
        "period_start": since_date,
        "branch": args.branch,
        "baseline_sha": args.baseline_sha,
        "exported_by": login,
        "script": "scripts/compliance/export-evidence.py",
        "complete": not unreadable,
        "alert_summary": alert_summary,
        "files": ex.files,
        "notes": [
            "GitHub keeps workflow logs and artifacts for at most 90 days on public repositories, and the account security log for a limited time; export regularly.",
            "The Actions runs list returns at most 1000 runs for a date filter; narrow --since for longer periods.",
            "The account security log and 2FA status of a personal account are not available through this export; see the settings checklist.",
        ],
    }
    (folder / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print()
    print(f"Files exported: {sum(1 for f in ex.files if f['status'] == 'ok')}, not found: "
          f"{sum(1 for f in ex.files if f['status'] == 'not_found')}, not enabled: "
          f"{sum(1 for f in ex.files if f['status'] == 'not_enabled')}, cannot read: {len(unreadable)}")
    if alert_summary:
        print("Alert summary: " + json.dumps(alert_summary))
    if not args.no_zip:
        archive = shutil.make_archive(str(folder), "zip", root_dir=folder.parent, base_dir=folder.name)
        print(f"Zip: {archive}")
    print(f"Folder: {folder}")
    if unreadable:
        print("Some records could not be read with this token (see MANIFEST.json). Run it again with the owner's own login.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
