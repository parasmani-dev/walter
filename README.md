# Walter

Walter scans JavaScript and TypeScript repositories for potential hardcoded credentials, request data reaching sensitive calls, and unrestricted package versions. It compares each successful scan with local history and produces a browser report plus JSON and Markdown downloads.

## Run locally on Windows

From this repository in PowerShell, run `npm.cmd run start:local` with Node.js 22 or newer. Open [Walter on localhost](http://127.0.0.1:3000). Local mode binds to the loopback address, opens without a service password, and saves comparison history in `.walter-data`. Public repository scans fetch source from GitHub. The scan server runs on Windows with Node.js.

Press `Ctrl+C` to stop a foreground run. Start it again with the same command to reuse the history. Set `PORT` for a different local port or `WALTER_DATA_DIR` for a different writable history directory.

Local mode reads `.env.local` at startup. Set `WALTER_ADVISORY_LOOKUP=1` there to check locked public package versions against OSV on each scan.

Set `WALTER_WATCH_REPOSITORY=owner/repository` in `.env.local` to enable automatic regression scans for a public GitHub repository. The watcher needs no API key. Walter checks `main` on startup and every five minutes while the local process is running. It compares the current head with the saved scan and queues a regression for a new head. If several commits arrive between checks, Walter scans the latest head. The home page shows the watcher and its latest scan report.

## Deploy

Walter is a single-instance web service. Users open the deployment's HTTPS URL, sign in as `walter` with the configured password, and submit a public GitHub repository. The server scans the default branch and stores comparison history on its persistent disk.

On a server with container support, build the included image. Set `WALTER_PUBLIC_ORIGIN` and `WALTER_PASSWORD` in the deployment environment, then run the image with a named volume.

```sh
docker build -t walter:hosted .
docker run -d --name walter --restart unless-stopped \
  -p 127.0.0.1:3000:3000 --mount source=walter-history,target=/var/lib/walter \
  -e WALTER_PUBLIC_ORIGIN -e WALTER_PASSWORD walter:hosted
```

This example binds the container port on the server for its HTTPS reverse proxy. Route the deployment hostname through that proxy to port 3000, preserving the external `Host` header. On a container platform, route its TLS ingress to the container's private port directly and mount the same persistent volume on every release. The application listens on `0.0.0.0` inside the container and serves HTTP behind the TLS boundary. Keep the backend port private. The health probe is `GET /health`.

For a server running Node.js 22 or newer directly, run `node scripts/build.mjs` and start `node dist/backend/src/index.mjs` under its service manager with the same environment, HTTPS ingress and persistent directory.

**Full security scan** runs the enabled checks. **Dependency check** inventories declared and locked packages and flags unrestricted versions. **Regression check** reruns the full checks against the same history as a full scan. All three modes can check supported lockfiles for advisories.

## Configuration

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | Internal HTTP port |
| `WALTER_PUBLIC_ORIGIN` | Required in hosted mode | External HTTPS origin, e.g. `https://walter.example.com` |
| `WALTER_PASSWORD` | Required in hosted mode | Shared password for the deployment's `walter` user. Set it through the host's secret configuration. |
| `WALTER_DATA_DIR` | `.walter-data` in local mode, `/var/lib/walter` in the container | Writable persistent directory for scan history. Required for direct hosted Node deployments. |
| `WALTER_ADVISORY_LOOKUP` | Off | Set to `1` to check public npm package names and versions in the OSV API. Pass it to the container when enabled. |
| `WALTER_BRANCH_PROTECTION` | Off | Set to `1` to check whether GitHub reports the scanned default branch as protected during full and regression scans. Pass it to the container when enabled. |

Keep one running process per volume and stop the previous writer before replacing it. Back up the volume to preserve history through host replacement. This deployment is for a team sharing one access credential and repository history. Job IDs and in-flight reports are held in memory.

Walter keeps the same finding ID through an unambiguous file rename or code move. Each successful scan saves comparison state as JSON on the mounted disk. To carry forward public-repository history from an earlier installation, copy the history files into this directory while Walter is stopped and grant its service user write access.

## HTTP API

| Request | Result |
| --- | --- |
| `GET /health` | Plain text `ok` |
| `POST /scan` | Accepts JSON and returns HTTP 202 with a `jobId` |
| `GET /scan/<jobId>` | Job status, progress, file tree, and completed reports or an error |
| `GET /scan/<jobId>/sarif` | Download active verified findings as SARIF 2.1.0 after a complete scan |
| `GET /scan/<jobId>/sbom` | Download the supported locked component inventory as CycloneDX 1.6 JSON after a completed scan |
| `GET /scan/<jobId>/gate` | Check a completed scan against the release policy |

Use HTTP Basic authentication over HTTPS for the interface and scan API. Submit `repositoryUrl`. Optional `mode` accepts `full`, `dependencies`, or `regression`.

```json
{"repositoryUrl": "https://github.com/owner/repo", "mode": "full"}
```

Poll until `status` is `COMPLETED` or `FAILED`. A completed job exposes `result.jsonReport` and `result.markdownReport`. Current and resolved findings have explicit classifications.

For a public full or regression scan, select **Check the last 10 commits for exposed credentials** or send `historyDepth` as an integer from 1 to 10. Walter starts from the archived commit and follows its first parents. It checks added lines in the available text patches using GitHub's public API without a token. Merge patches, missing or truncated diffs, and API limits are reported as coverage gaps. [GitHub commit API](https://docs.github.com/en/rest/commits/commits#get-a-commit)

The browser, JSON and Markdown show Git history findings with redacted values and their commit, path and line. The repository's history file holds the latest redacted Git history report and retains it across normal scans and restarts. Historical findings are informational and separate from current-tree scores, regression classifications and CI gates.

The release gate returns HTTP 200 for `PASSED`, 422 for `BLOCKED`, and 409 for `INCOMPLETE`. It defaults to all active verified findings with severity `HIGH` or `CRITICAL`, plus matched dependency advisories. Use `minimumSeverity` to choose a threshold, `scope=introduced` for new and returning findings, and `commit=<sha>` to require a report for a specific commit. The gate applies to the selected scan mode and enabled checks. Walter scans the public repository's default branch.

## Checks

Full and regression scans check syntax, static relative imports with explicit extensions, and supported request flows in JavaScript, TypeScript, JSX and TSX. In JSX, Walter checks tag structure and analyzes embedded expressions as code. Node's built-in type stripping, available in the Node 22 series from 22.13, also enables typed assignment and simple branch-flow checks. Walter checks npm and production dotenv settings, Dockerfiles, explicit privileged mode in supported Docker Compose and Kubernetes YAML, GitHub Actions workflow permissions and dependency declarations, and possible hardcoded credentials. It checks exact step references against the supported `actions.lock` format and checks reusable workflows directly for mutable references. Unsupported forms can produce coverage gaps or require review. Project-wide type checking and runtime behavior require separate validation.

When branch protection is enabled, Walter uses GitHub's public REST API without a token. It checks GitHub's protection flag against the exact commit in the source archive. A verified unprotected branch is a high-severity finding. Missing, rate-limited or mismatched metadata yields incomplete coverage and preserves prior findings. The check covers the reported flag, with individual rule settings outside its scope. [GitHub branch API](https://docs.github.com/en/rest/branches/branches)

Add a root `.walter-policy.json` for project-specific checks. Each check selects a strict JSON file and a property path. Omit `equals` to require the property. To compare a value, use a JSON scalar. Policies can add up to 32 checks and leave built-in verification active.

```json
{"version":1,"checks":[{"id":"private-package","file":"package.json","key":["private"],"equals":true}]}
```

Walter reads direct and transitive public registry components from npm lockfiles and shrinkwrap versions 2 and 3, single-document pnpm lockfile format 9, Yarn Classic v1 and Yarn v4 lockfile format 8. The browser's **CycloneDX** download includes exact versions and lockfile paths with inventory coverage. It exports a component inventory with dependency relationships outside its scope. Unsupported formats, unsupported sources and manifest drift produce incomplete coverage. Inventory and export run with advisory lookup disabled. [CycloneDX 1.6 JSON](https://cyclonedx.org/docs/1.6/json/)

With advisory lookup enabled, Walter sends deduplicated public npm ecosystem package names and exact locked versions to OSV. The report links matches to OSV and records lookup failures as coverage gaps. Previously open advisory findings stay open through incomplete scans. Walter fetches details for up to 16 distinct advisories per scan and shows recognized published severity and fixed boundaries for matching stable-version intervals. Findings with unknown severity carry zero score weight. Fixed boundaries need dependency compatibility testing before use as upgrades. [OSV batch lookup](https://google.github.io/osv.dev/post-v1-querybatch/), [OSV detail lookup](https://google.github.io/osv.dev/get-v1-vulns/)

## Draft fix pull requests

Each user brings a fine-grained GitHub token scoped to their repository with **Contents** and **Pull requests** write access. They enter it in a masked field when opening a draft. Walter sends the token to GitHub for that request and clears the field on submission or dismissal. Token values stay out of reports and scan history.

An optional `WALTER_FIX_REPOSITORIES` value lets the host restrict drafts to a comma-separated list of `owner/repository` names. Otherwise GitHub checks the submitted credential against the scanned repository.

Run a full scan for a public repository. Expand an eligible finding to review the proposed edit and choose **Open draft PR**. Supported fixes enable certificate verification in the root `.npmrc` and enable Node.js certificate verification or turn off `DEBUG` and `APP_DEBUG` in a simple root `.env.production`. Walter checks the scanned commit and preserves the other lines. GitHub receives a draft on a separate branch for a maintainer to review and test.

For API clients, send `findingId` and `githubToken` in the HTTPS JSON body of `POST /scan/<jobId>/draft-pr`. Keep request-body logging disabled for this route at ingress.

### Tested dependency upgrades

Enable `WALTER_ADVISORY_LOOKUP=1` and set `WALTER_UPGRADE_REPOSITORIES` to the repositories whose test scripts the deployment operator approves. Build the included Dockerfile as `walter:runner` and set `WALTER_UPGRADE_IMAGE=walter:runner`. Run the Node service on a dedicated Linux host with access to a local rootless Docker engine. The standard web container can continue serving scans and configuration drafts. The service launches a fresh non-root runner with no network, host mounts, or user GitHub credentials. [Docker runtime settings](https://docs.docker.com/reference/cli/docker/container/run/)

For an eligible advisory, choose **Test dependency upgrade**. Walter starts from the exact installed version in the scanned commit, selects a published compatible fix, and pins it in `package.json` and `package-lock.json`. It verifies tarball integrity and advisory status before an offline `npm ci` and the repository's `npm test`. Install lifecycle scripts are disabled. The report shows the tested changes and the draft action after validation passes. Supply your own fine-grained GitHub token when opening the draft. A changed base commit requires a fresh scan and validation. [npm clean install](https://docs.npmjs.com/cli/commands/npm-ci/)

The first supported layout is a single root npm project with a version 3 `package-lock.json`, a test script, and public registry tarballs with SHA-512 integrity. Walter upgrades direct leaf packages within the same major release, or the same minor release for versions below 1.0. Peer constraints, multiple installed copies, custom registry configuration, and workspace layouts require manual review. Validation is attached to the current scan job.

API clients start validation with `POST /scan/<jobId>/prepare-upgrade` and a JSON body containing `findingId`. Poll the existing job endpoint for `upgrades[findingId].status`. A `PASSED` result includes the tested changes. Publish through the same draft endpoint used for configuration fixes.

## Build and test

```sh
node --test backend/test/walter.test.mjs
node scripts/build.mjs
```

The build runs the test suite and release benchmarks, syntax-checks the application, then copies distributable files under `dist/`. Run `node backend/test/accuracy.mjs evaluation` for the original benchmark or `node backend/test/phase-benchmark.mjs` for the typed flow, workflow and configuration benchmark. The browser and downloadable reports show verified evidence, review decisions and coverage gaps. The build and tests use Node's standard library.

See the [architecture and scan limits](ARCHITECTURE.md) and the [comparison with related projects](docs/comparison.md). The PDFs and diagram export in `docs/` are historical design and hackathon records.
