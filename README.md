# Walter

Walter is a local security scanner for JavaScript and TypeScript repositories, including JSX and TSX. It shows how a finding was verified, compares each scan against saved history, and lets you explore findings by file in the browser. The scanner uses Node.js built-ins and can scan public GitHub repositories without an API key.

| Area | What Walter checks |
| --- | --- |
| **Code and templates** | Trace supported request and stored values into database queries, commands, URLs, file and ZIP writes, and Pug compilation. Review authorization and caching patterns. |
| **Credentials and configuration** | Find potential exposed secrets, disabled TLS checks, excessive workflow permissions, privileged containers, and mutable references. Git history scanning is opt-in. |
| **Dependencies** | Inventory exact npm, pnpm, and Yarn lockfile versions. Enable OSV advisory checks or export a CycloneDX software bill of materials. |
| **Regression and release checks** | Track new, returning, and resolved findings. Watch a public repository’s `main` branch and use the release gate to check a scanned commit. |

## Run locally on Windows

From this repository in PowerShell, run the following with Node.js 22.13 or newer for the supported TypeScript checks.

```powershell
npm.cmd run start:local
```

Open Walter, enter a public GitHub repository, and select **Start scan**. Local mode binds to the loopback address, opens without a service password, and saves comparison history in `.walter-data`. Public repository scans fetch source from GitHub. [Open Walter on localhost](http://127.0.0.1:3000)

Press `Ctrl+C` to stop a foreground run. Start it again with the same command to reuse the history. Set `PORT` for a different local port or `WALTER_DATA_DIR` for a different writable history directory.

Local mode reads `.env.local` at startup. Set `WALTER_ADVISORY_LOOKUP=1` there to check locked public package versions against OSV on each scan.

Set `WALTER_WATCH_REPOSITORY=owner/repository` in `.env.local` to enable automatic regression scans for a public GitHub repository. The watcher needs no API key. Walter checks `main` on startup and every five minutes while the local process is running. It compares the current head with the saved scan and queues a regression for a new head. If several commits arrive between checks, Walter scans the latest head. The home page shows the watcher and its latest scan report.

## Screenshots

The screenshots show Walter scanning a synthetic demo repository.

**Scan progress** shows each backend stage, what it is doing, and which checks were skipped.

![Walter scanning a demo repository with a stage-by-stage progress bar](docs/images/scan-progress.png)

**Scan report** shows the release gate, priority findings, and the repository tree. Select a file to filter the findings, or download the summary and evidence.

![Walter scan report showing the release gate, findings, and expandable repository tree](docs/images/scan-report.png)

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

Poll until `status` is `COMPLETED` or `FAILED`. A completed job exposes `result.jsonReport`, the concise `result.summaryMarkdown`, and `result.markdownReport` with the full evidence. Current and resolved findings have explicit classifications. In the browser, select a file in the repository tree to filter findings. **Download summary** includes priorities and a compact tree. Use **More exports** for detailed Markdown, JSON, SARIF or CycloneDX.

For a public full or regression scan, select **Check the last 10 commits for exposed credentials** or send `historyDepth` as an integer from 1 to 10. Walter starts from the archived commit and follows its first parents. It checks added lines in the available text patches using GitHub's public API without a token. Merge patches, missing or truncated diffs, and API limits are reported as coverage gaps. [GitHub commit API](https://docs.github.com/en/rest/commits/commits#get-a-commit)

The browser, JSON and Markdown show Git history findings with redacted values and their commit, path and line. The repository's history file holds the latest redacted Git history report and retains it across normal scans and restarts. Historical findings are informational and separate from current-tree scores, regression classifications and CI gates.

The release gate returns HTTP 200 for `PASSED`, 422 for `BLOCKED`, and 409 for `INCOMPLETE`. It defaults to active verified findings with severity `HIGH` or `CRITICAL`, plus matched dependency advisories. The `testOnly` summary lists request flows, syntax issues and missing imports in conventional JavaScript and TypeScript test paths, with a count of threshold matches and coverage gaps. Those code checks are advisory for the release gate. Credential, dependency and configuration checks retain their normal gate policy. Use `minimumSeverity` to choose a threshold, `scope=introduced` for new and returning findings, and `commit=<sha>` to require a report for a specific commit. The gate applies to the selected scan mode and enabled checks. Walter scans the public repository's default branch.

## Checks

Full and regression scans check syntax, static relative imports with explicit extensions, and supported request flows in JavaScript, TypeScript, JSX and TSX. In JSX, Walter checks tag structure and analyzes embedded expressions as code. Node's built-in type stripping, available in the Node 22 series from 22.13, also enables typed assignment and simple branch-flow checks. Walter supports simple numeric TypeScript enums and preserves the original report line numbers. Walter checks npm and production dotenv settings, Dockerfiles, explicit privileged mode in supported Docker Compose and Kubernetes YAML, GitHub Actions workflow permissions and dependency declarations, and possible hardcoded credentials. It flags literal Swig settings that disable autoescaping and Docker Actions references without a SHA-256 digest. It checks exact Git step references against the supported `actions.lock` format and checks reusable workflows directly for mutable references. Unsupported forms can produce coverage gaps or require review. Project-wide type checking and runtime behavior require separate validation.

The request-flow checks track supported inputs into SQL statement text, shell command strings, outbound URLs and filesystem paths. They distinguish separately bound SQL values, fixed HTTP origins and fixed Express file roots from the destination argument. Walter links proven arguments to supported named helpers and snapshot-local CommonJS exports, and follows a request-backed Node XML-RPC decoder through a literal dispatch table. Caller and guard locations appear in the evidence. Walter tracks a separator-aware directory check on the exact resolved value and checks whether a modeled helper can shorten a filename after its suffix was checked. Snapshot symlinks are recorded without following them. When links are present, a lexical boundary check alone needs review. A check on the same value returned by `fs.realpathSync` or awaited `fs.promises.realpath` can establish containment at that point. An observed operation that can change the checked path before use returns the candidate to review. This includes supported same-file helpers, callbacks directly invoked by a helper or by a call to a local `const`, and awaited `Promise.resolve().then(...)` continuations. Walter keeps build-excluded TypeScript examples in the runtime scan when a supported static or dynamic import can load them. Credential checks still run on examples read as text. Stored-flow review links supported Sequelize primary-key lookups and request-body updates to the same imported model and field, with setter locations recorded for review. Direct rendering of the stored value immediately after an explicit `text/plain` response header can be dismissed. Filesystem changes outside the modeled calls and unmodeled storage APIs require separate evidence.

File-change evidence can follow up to two named ES-module imports or snapshot-local CommonJS module calls and points to the filesystem operation. In literal Express routes with inline callbacks, Walter carries checked paths through `res.locals` when a callback calls terminal `next()`. For stored values, Walter follows explicit plain-text headers through supported imported middleware and literal router mounts in registration order. It follows fluent `route()` calls with distinct HTTP methods and flattens supported callback arrays in order. For a stable, module-level `const` route object with direct handler attachments, the proof uses the route creation position and cites the later attachment. Spreads, escaping route objects, ambiguous method chains, and conflicting mounts stay in review.

For default EJS views, Walter follows literal relative includes through a balanced HTML layout to the escaped field and reports the included file and line. It can resolve a conditional `res.render()` selector through constant aliases to up to four literal EJS filenames. It can also follow values in an `Object.freeze()` table when a string check and an `Object.hasOwn()` check establish the same constant lookup key. Walter cites the table, key check, and possible templates. Every possible view must prove HTML text escaping for the same field before Walter dismisses the candidate. Dynamic includes, unresolved view names, custom engines, raw values, and script and attribute contexts stay in review.

The request-flow checks also trace direct redirect destinations, uploaded data reaching `node-serialize`, XML parsed with explicit entity substitution, and query values passed through supported CommonJS constructor methods into MongoDB `$where` expressions.

For a later request that evaluates a stored field, Walter can verify the flow when it resolves the setter and confirms that the setter only applies known HTML filtering. Opaque storage transformations stay in review. The evidence cites the request write, the setter, the later lookup, and the evaluator.

Walter can inspect static imports in TypeScript validated by Node even when named decorators need a separate projection for import extraction. It resolves supported extensionless relative paths and directory indexes when the snapshot establishes a compatible TypeScript module-resolution mode. Files with verified build exclusions and text-reader evidence retain credential checks and carry the reader location in coverage. Their contents are assessed as source examples.

Walter checks bounded account-response patterns for a URL-only shared profile cache and private fields gated by the requested account's role. It also checks supported Mongoose writes for an account selected without ownership or recovery proof, and native MongoDB queries for request data reaching a raw `$where` predicate. Route, authentication and write locations appear in the evidence. Walter can trace a snapshot-local redirect validator that compares raw URLs by substring. A path guard that checks one separator keeps the candidate in review with a platform-specific containment explanation. Fixed Pug templates can establish escaped text rendering when the complete template stays within the supported text-only syntax.

When the same database result reaches a response review, Walter links that review to the verified finding and keeps the response verdict separate. File evidence distinguishes an observed change from a separate metadata check and read. Pug evidence distinguishes values passed as render data from values inserted into template source before compilation.

For supported ZIP upload handlers, Walter traces uploaded bytes through the entry pathname to the extraction write. A verified finding identifies a substring check that fails to enforce the extraction directory. A metadata check and read through the same open handle can dismiss the pathname-reopen concern while leaving the initial pathname subject to its own checks. Walter records branch-specific evidence when a fixed Pug interpolation keeps the stored field in render-time data.

For supported archive library shapes, Walter checks parent containment and the final write destination independently. It can follow ZIP.js entry names through a caller-provided stream to a filesystem write. A dismissal on the supported path requires skipping archive symlinks, validating a single filename component, and opening it exclusively inside a fresh extraction directory.

Walter follows the Pug client compiler's name option into code generation. A request-supplied name sent to an inline or supported repository-local `generateCode` plugin goes to review. Walter records a dismissal when it can show that the imported plugin rejects invalid identifiers and forwards the same checked value. For fixed Pug views with a resolved layout, a dismissal identifies the particular escaped output and render local.

When branch protection is enabled, Walter uses GitHub's public REST API without a token. It checks GitHub's protection flag against the exact commit in the source archive. A verified unprotected branch is a high-severity finding. Missing, rate-limited or mismatched metadata yields incomplete coverage and preserves prior findings. The check covers the reported flag, with individual rule settings outside its scope. [GitHub branch API](https://docs.github.com/en/rest/branches/branches)

Add a root `.walter-policy.json` for project-specific checks. Each check selects a strict JSON file and a property path. Omit `equals` to require the property. To compare a value, use a JSON scalar. Policies can add up to 32 checks and leave built-in verification active.

```json
{"version":1,"checks":[{"id":"private-package","file":"package.json","key":["private"],"equals":true}]}
```

Walter reads direct and transitive public registry components from npm lockfiles and shrinkwrap versions 2 and 3, single-document pnpm lockfile format 9, Yarn Classic v1, and modern Yarn lockfile formats 8 and 10. For npm bundles, it reads exact bundled versions when the lockfile ties them to a public registry tarball with a recorded integrity value. Supported built-in Yarn compatibility locators are checked against exact registry base entries, and the JSON inventory records their patch hashes. OSV results for those entries describe the registry base version. Assess changes made by a patch through source review. The browser's **CycloneDX** download includes exact versions and lockfile paths with inventory coverage. It exports a component inventory with dependency relationships outside its scope. Unsupported formats, unsupported sources and manifest drift produce incomplete coverage. Inventory and export run with advisory lookup disabled. [CycloneDX 1.6 JSON](https://cyclonedx.org/docs/1.6/json/)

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

The build runs the test suite, including fixture-based release checks, syntax-checks the application, then copies distributable files under `dist/`. Run the pinned repository benchmarks separately with the commands below. The build and tests use Node's standard library.

## How results are measured

The progress bar counts actual completed backend stages. Skipped stages remain visible in the timeline. Completed stages show their outcome and time. For OSV, Walter also shows the number of selected locked versions checked while the lookup is running.

**Verified** means Walter completed the rule's evidence checks for the snapshot. A literal credential match does not establish that the credential is valid. An OSV match verifies the package and locked version against a published advisory. Runtime reachability requires separate evidence. **Needs review** means the available evidence was insufficient, and **Dismissed** means the observed evidence ruled out the candidate within the rule's scope. These verdicts provide evidence categories. Walter does not assign an individual finding a statistical confidence percentage.

Severity describes expected impact. The security score uses weights of 1 for low, 5 for medium, 10 for high, 20 for critical, and 0 for unknown severity. New or returning findings use 1.5 times the weight of persistent findings. The score is `round(100 × exp(-weighted total / 100))`. The release gate separately applies its severity threshold and policies for dependency advisories and test-only evidence.

Run `npm run benchmark` for offline synthetic benchmarks. The `--real` option adds the pinned NodeGoat, Checkout and Express repos with live OSV and runs the archive and Pug release gate below. Synthetic precision divides true positives by all flagged cases. Recall divides true positives by all labeled issues. The public-repo benchmark measures known issues found and safe controls flagged. Findings beyond those labels are unscored in this evaluation. Coverage gaps and review counts are reported separately. Each pinned snapshot runs three times and reports the median and range for worker analysis and end-to-end scan time.

Run the archive and Pug release gate on its own with `npm run benchmark -- --archive-pug`. It verifies the archive checksum and commit before scoring three known issues and eight safe controls across nine source snapshots. Each snapshot has its own scan history. All three runs must verify every issue and explicitly dismiss every safe control. A failing gate exits with status 1 and lists each mismatch. This gate uses static analysis with OSV off. The first run caches the pinned archives under `.walter-data/benchmark-archives`. To use existing copies offline, pass `--archive-dir` with a directory containing each archive named by the `id` in [the release labels](backend/test/archive-pug-benchmark-labels.json) followed by `.tar.gz`.

Run the Juice Shop timing gate against a separate checkout of the reference Walter version.

```powershell
npm run benchmark:juice -- --baseline "C:\path\to\walter-reference"
```

Walter verifies and caches the pinned Juice Shop archive. Supply `--archive "C:\path\to\juice-shop.tar.gz"` to use an existing copy offline. The command warms up each scanner once and alternates the order of five local scan pairs. It reports the median paired change for worker analysis and the full scan. It exits with status 1 if either median increase exceeds the greater of 250 ms or 10% of its baseline median. OSV and branch protection are disabled during the comparison.

See the [architecture and scan limits](ARCHITECTURE.md) and the [comparison with related projects](docs/comparison.md). The PDFs and diagram export in `docs/` are historical design and hackathon records.
