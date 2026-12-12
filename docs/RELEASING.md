# Releasing

Pushing a `v*` tag runs `.github/workflows/release.yml`. The integrations (the
GitHub Actions, AWS, Azure DevOps, GitLab and Bitbucket) default to
`version: latest`, which they resolve through
`github.com/trustabl/agent-reliability-analyzer/releases/latest`. GitHub's
"latest" skips pre-releases and drafts, so a release only reaches users when it
is promoted, and it is promoted only after every integration has run against it.

## Flow

1. **release** builds every archive with goreleaser and publishes the GitHub
   release as a **pre-release**. `/releases/latest` does not move. goreleaser
   writes the Homebrew formula and Scoop manifest but does not push them.
2. **gate-\*** jobs run in parallel against that exact tag, on the sample agent
   repo `testdata/deterministic-fixture`:
   - `gate-assets`: downloads all five archives from the public release URL,
     checks each against `checksums.txt`, runs the one for the runner (Linux
     amd64 and arm64, macOS, Windows) and scans the fixture.
   - `gate-action`: `trustabl/trustabl-action@main` with `version: <tag>`.
   - `gate-forge-action`: `trustabl/trustabl-forge-action@main` with `version: <tag>`.
   - `gate-scripts`: `scripts/release-gate.sh` fetches the AWS scan script, the
     Bitbucket pipe, the GitLab component (its job script is extracted from
     `templates/scan.yml`) and the Azure DevOps task (built from source) from
     their `main` branches and runs each with the tag.

   Each check needs the binary downloaded, its sha256 verified, and a scan of
   the fixture that exits 1 with findings in the JSON and SARIF output. An exit
   2 (the scan broke) fails the gate.
3. **promote** (needs every gate) marks the release as a full release and as
   latest. A pre-release tag (`vX.Y.Z-rc.N`) passes the gate and stays a
   pre-release.
4. After promote, and only then: **publish-taps** pushes the Homebrew formula and
   Scoop manifest (final tags only), **docker** pushes the image and `:latest`,
   **snap** publishes, and **bump-integrations** opens the pin bumps.

If a gate fails, the workflow fails, nothing is promoted, and nothing in step 4
runs. The pre-release stays on GitHub and nobody on `latest` is affected.

## When the gate fails

Read the failing job. Either the release is broken or an integration is.

- **Release is broken**: fix it, delete the pre-release and the tag
  (`gh release delete vX.Y.Z --cleanup-tag`), and tag again with a new version.
- **Integration is broken** (its `main` is at fault): fix it there, then
  re-run the failed jobs (Actions, "Re-run failed jobs"). The gate always tests
  the integrations at `main`, so no change here is needed. The jobs after the
  gate run once everything is green.
- **Fixture or gate script is wrong**: fix it on `main`, then tag again.
  Re-running uses the workflow and scripts of the tag commit.

## Promoting by hand

Only after the same checks have passed some other way. Both steps are safe to
repeat.

```sh
# 1. make it the latest release
id=$(gh api repos/trustabl/agent-reliability-analyzer/releases/tags/vX.Y.Z --jq .id)
gh api -X PATCH repos/trustabl/agent-reliability-analyzer/releases/$id -F prerelease=false -f make_latest=true

# 2. run what follows it: re-run the publish-taps, docker, snap and
#    bump-integrations jobs of the tag's run, or for the integrations:
gh workflow run bump-integrations.yml -f version=vX.Y.Z
```

The formula and manifest are in the `tap-files` artifact of the tag's run.

## Running a gate check locally

```sh
scripts/release-gate.sh <assets|aws|bitbucket|gitlab|azure> vX.Y.Z-rc.N testdata/deterministic-fixture
```

It needs `curl`, `jq`, `bash` 4 or later and, for `gitlab` and `azure`,
`python3` with PyYAML and `node`/`npm`.
