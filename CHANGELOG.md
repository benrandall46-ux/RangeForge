# Changelog

All notable changes to RangeForge. Versions follow [SemVer](https://semver.org/).
`build\publish.ps1 -Release` reads this file: the section under `## <version>`
becomes that version's GitHub release notes, so add a section before every release.

## 1.5.1

- In-app updater now reads its version from Directory.Build.props (was pinned to 1.1.7)
  and defaults to `latest.json` on this repo if Settings > Update manifest URL is blank.
- `build\publish.ps1` publishes to GitHub releases and updates latest.json in one step.

## 1.5.0 and earlier

Pre-GitHub. See git history once the repo is pushed.
