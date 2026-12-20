# Notes for Claude

## Versioning

Before opening each pull request, set the server version (`Version` in `internal/server/limits.go`) to the
version on the base branch plus 0.0.1 for each commit in the pull request. Example: main is at 0.4.0 and the
branch has 11 commits, so the version becomes 0.4.11.

- Run `scripts/bump-version.sh`, which counts the commits and updates the code and the example in
  `docs/cloud-api.md`, then commit with the message it prints (`Set version to x.y.z`).
- Merge commits and the "Set version to" commit itself are not counted. If more commits are added after
  that, run the script again before the pull request is merged.
- Change the major or minor number only when the user asks. `APIVersion` is separate: raise it only for a
  change that would break existing apps.

## Web portal browser checks

The web portal and the invite page have browser checks in `e2e/` (README, "Browser checks of the web
portal"), run by `.github/workflows/portal-browsers.yml` in Chromium, Firefox and WebKit. Keep them in step
with the pages, in the same pull request as the change:

- **What counts as a change:** `internal/server/portal.go`, `internal/server/joinpage.go`, anything in
  `internal/server/portal/` or `internal/server/joinpage/` (page, script, styles), the portal and invite page
  sections of `docs/cloud-api.md`, and server behaviour the portal relies on (sign-in, approvals, the account,
  devices, backups and teams calls, the served policy pages).
- **New page, action or message:** add a test for it in `e2e/tests/portal.spec.js`.
- **Changed or removed page, action or wording:** update or remove the tests that use it. The tests find
  elements by their text, so a reworded button or heading needs the test changed with it.
- **Changed security headers:** update `wantPortalHeaders` in `internal/server/portal_test.go` (or the invite
  page's checks in `joinpage_test.go`), the header descriptions in `docs/cloud-api.md`, and any browser check of that header's effect. If portal.js starts needing a
  Trusted Types sink, change the code instead of loosening the policy.
- **New served path or file the portal depends on:** add it to the `paths` lists (both of them) in
  `portal-browsers.yml`.
- Run the checks before pushing, at least `npx playwright test --project=chromium` where only Chromium is
  available, and say in the pull request which browsers ran locally. CI runs all three.
- Never skip, loosen or delete a check to get a green run. If a check fails, find out whether the portal or
  the check is wrong and fix that.

## Requirements

`REQUIREMENTS.md` tracks every SRS requirement (R1–R16) and stretch requirement (S1–S11) as done, in
progress or not started for this repository. Keep it current in every pull request:

- Change the rows for each requirement the pull request builds, changes or removes (status and notes), and
  update the version on the "Status as of" line to the one the pull request sets.
- Run `python3 scripts/requirements.py` to rewrite the summary, and commit it with the rows.
- If no requirement is affected, put `Requirements: no change` on a line of its own in the pull request
  description instead.
- The Requirements workflow (`.github/workflows/requirements.yml`) checks both on every pull request.
- Mark a requirement done only when it is built and works as its SRS success measure describes. When the SRS
  is revised, update the rows and the source line.
