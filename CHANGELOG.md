# Changelog

All notable changes to RangeForge. Versions follow [SemVer](https://semver.org/).
`build\publish.ps1 -Release` reads this file: the section under `## <version>`
becomes that version's GitHub release notes, so add a section before every release.

## 1.5.3

- Settings tab now spans the full window instead of being capped at 520px.

## 1.5.2

- Installer: optional Bitdefender exclusion task. Detects Bitdefender, copies the install
  path to the clipboard, opens the console, and shows step-by-step instructions
  (Bitdefender blocks third-party exclusions, so this is the supported guided flow).
- Start-menu shortcut "RangeForge - Add Bitdefender Exclusion" to run the helper later.

## 1.5.1

- In-app updater now reads its version from Directory.Build.props (was pinned to 1.1.7)
  and defaults to `latest.json` on this repo if Settings > Update manifest URL is blank.
- `build\publish.ps1` publishes to GitHub releases and updates latest.json in one step.

## 1.5.0 and earlier

Pre-GitHub. See git history once the repo is pushed.
