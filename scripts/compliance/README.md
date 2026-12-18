# Compliance scripts

Read-only scripts for the SOC 2 evidence of this repository. Both use the GitHub CLI (`gh`)
and Python 3.8 or later, and only read from GitHub.

Run them with **your own** GitHub login (the repository owner), not a GitHub App token:
GitHub hides most settings from app tokens, and the scripts then report them as unreadable.

```bash
unset GH_TOKEN GITHUB_TOKEN
gh auth login --hostname github.com --git-protocol https --web --scopes read:user
```

## verify-github-settings.py

Checks the GitHub settings that the controls rely on (Actions, the `develop` and release tag
rulesets, merge settings, Dependabot, secret scanning and push protection, CodeQL, private
vulnerability reporting, access) and prints one line per check:

| Status | Meaning |
|---|---|
| PASS | The setting is as required. |
| FAIL | The setting is wrong or missing; the line says what was found. |
| CANNOT_READ | The token could not read the setting. Never treated as a pass. |
| INFO | An inventory to review by a person (secret names, environments, apps). |
| MANUAL | Evidence GitHub's API cannot provide (account security log); collect it by hand. |

```bash
python3 scripts/compliance/verify-github-settings.py --out-dir compliance-output
```

It writes `compliance-output/github-settings-<repo>-<UTC timestamp>.json` and exits with 0
only when there is no FAIL and no CANNOT_READ. Options: `--repo owner/name`,
`--required-check NAME` (repeat to replace the default required checks),
`--allow-collaborator LOGIN`.

Besides the settings themselves, it checks that each required status check is bound to GitHub
Actions (a check with no source accepts a status from any app), that conversations must be
resolved before merging, that the release tag rules block deletion, update and force push
with an empty bypass list, that CodeQL covers Java/Kotlin and GitHub Actions, that the
dependency graph contains the Java (Maven) dependencies, and that the Dependency Submission
workflow last succeeded on `develop`.

Some evidence cannot be read through the API and is reported as MANUAL, never as PASS:

- **Account security log**: export it from Settings → Archives → Security log.
- **GitHub Apps with access**: when the token cannot list them, review Settings → GitHub Apps
  and the account's Applications page, and keep screenshots.
- **Two-factor authentication**: GitHub returns the `two_factor_authentication` field to some
  tokens only. When it is missing, the 2FA screenshot is the evidence.

### Pass condition for the owner's run

Both scripts exit with 0, and every MANUAL and INFO line has been reviewed and backed by the
screenshot or export it names. Keep the exit codes with the output:

```bash
mkdir -p compliance-output
python3 scripts/compliance/verify-github-settings.py --out-dir compliance-output > compliance-output/verify-console.txt 2>&1
echo "verify exit code: $?" | tee -a compliance-output/verify-console.txt
python3 scripts/compliance/export-evidence.py --out-dir compliance-output --baseline-sha dfc69ed7b > compliance-output/export-console.txt 2>&1
echo "export exit code: $?" | tee -a compliance-output/export-console.txt
```

## export-evidence.py

Exports the records auditors ask for into a dated folder and a zip:
repository settings, collaborators and invitations, rulesets and branch protection, Actions
settings and run history, pull requests with author, reviews, checks and the self-review
checklist count, commits on `develop` that did not come from a pull request of this
repository, Dependabot, code scanning and secret scanning alerts with summaries, private
vulnerability reporting, security advisories, deploy keys, webhooks, secret and variable
names, tags and releases. `MANIFEST.json` lists every file with its SHA-256 and anything that
could not be read.

```bash
python3 scripts/compliance/export-evidence.py --out-dir compliance-output --baseline-sha dfc69ed7b
```

`--baseline-sha` is the `develop` commit the fork was created from; commits before it are
upstream history and are not reported as changes without a pull request. `--since YYYY-MM-DD`
sets the start of the period (default: the date the repository was created). The exit code is
1 when any record could not be read.

Secret values are never stored: secret scanning alerts are exported without the secret,
secrets and variables by name only, and webhooks by target host only.

## rulesets/

Importable ruleset definitions (Settings → Rules → Rulesets → New ruleset → Import a ruleset):
`develop-ruleset.json` and `release-tags-ruleset.json`. `develop-ruleset.json` is the final
state, with the required status checks and signed commits. Turn signed commits on only when every
commit on the open pull requests shows as Verified: GitHub checks each commit a pull request
brings in, even for a squash merge.
