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
