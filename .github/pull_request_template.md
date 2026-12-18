## Summary

<!-- What changed, and why. One or two short paragraphs. -->

## Linked ticket

<!-- Optional. A link to the ticket, issue or request this change comes from. -->

## Risk and impact

<!-- What could break, who or what is affected (API, database schema, configuration,
     security, performance), and how bad it would be. Say "Low: docs only" when that is all. -->

- Risk level: Low / Medium / High
- Areas affected:

## Testing done

<!-- How you checked the change: tests added or run, manual steps, CI jobs that cover it. -->

## Rollback

<!-- How to undo this change if it causes a problem after merge (for example: revert this PR;
     a database migration needs a follow-up changeset; a configuration value must be reset). -->

## Self-review checklist

Every box must be ticked before merging. This repository has a single maintainer, so this
review replaces a second reviewer; leave a comment on the PR if an item does not apply and why.

- [ ] I read the full diff on GitHub, file by file, including generated and configuration files.
- [ ] The summary above explains what changed and why, and the title follows the title check
      (`type(scope): description`, for example `fix(loan): correct schedule rounding`).
- [ ] Risk and impact are filled in, including any database, API, configuration or security effect.
- [ ] Tests cover the change, or "Testing done" says why none are needed.
- [ ] "Rollback" says how to undo the change.
- [ ] No secrets, credentials, keys or personal data are added (the secret scan passed).
- [ ] Changes to security settings, authentication, permissions, CI workflows or Liquibase changelogs
      were checked a second time.
- [ ] All required checks passed. None were skipped or overridden.
- [ ] Merge method: **Squash and merge** for our own changes. **Create a merge commit** for syncs
      from upstream `apache/fineract` (it keeps upstream history, so later syncs stay clean) and for
      Dependabot pull requests (their commits are signed by GitHub, and the merge commit keeps them).
