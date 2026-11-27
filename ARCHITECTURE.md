# Walter architecture

A single Node.js process serves the interface and executes scan jobs behind HTTPS ingress. The browser uses same-origin fetch and native HTML controls. Walter checks the external hostname, browser origin and shared HTTP Basic credential. The health probe is available to the host without credentials.

```text
Browser → HTTP scan queue → source snapshot → local checks
                                             ↓
                       browser report ← validation and history
```

## Source and execution

1. `backend/src/index.mjs` validates JSON submissions, queues up to eight outstanding jobs and runs one at a time. Polling returns actual job stages. The last 24 jobs are available in memory. Restarting clears that cache.
2. The hosted API accepts public GitHub repositories. `backend/src/source.mjs` fetches a default-branch archive from a fixed HTTPS host and reads file entries in memory. An embedded folder reader supports offline tests. Symlink entries, generated directories, dependency directories and lockfiles are skipped. The snapshot ID hashes the ordered paths and contents of included text files. A Git archive can also supply a commit SHA.
3. `backend/src/checks.mjs` proposes credentials using signature, entropy and context. At least two signals must agree. The verifier checks the snapshot line, literal boundaries, comments and placeholder markers. It never attempts to use a credential. `backend/src/flows.mjs` records destination arguments, reaching assignments and recognized request properties. It can inspect simple single-parameter identity and constant-return helpers. Templates, complex expressions, destructuring and arbitrary interprocedural behavior have limited coverage.
4. The manifest check inventories dependency groups in each package.json and flags unrestricted versions. Advisory lookup is deferred. Dependency-only scans have their own history.
5. `backend/src/report.mjs` verifies finding structure, file membership and secret redaction before comparing results. Each repository and scan scope has its own JSON history file. Walter writes a temporary file beside it and renames the file after report construction succeeds. One process owns each data directory. Failed jobs preserve the previous baseline.
6. `frontend/app.js` renders job states, the file tree, findings, dependency inventory, score history and export controls. The browser loads the bundled logo and system fonts from the local installation.

A bounded worker runs analysis off the HTTP thread. It uses Node's parser in compile-only mode and compares statically declared module paths with the snapshot. It stops after 45 seconds or if it cannot complete within its memory budget. npm, dotenv, Dockerfile and repository JSON policy checks run in the same worker. Policy data adds bounded checks and has no authority to alter built-in findings.

The analysis worker reads supported npm, pnpm and Yarn lockfiles separately from source checks. It collects exact public registry components and their lockfile paths, records gaps and supplies the CycloneDX inventory. Optional advisory lookup deduplicates package versions, queries the OSV API within a fixed time and response budget, and records lookup gaps. Unknown advisory severity carries zero score weight. An incomplete advisory pass defers prior resolutions.

Optional default-branch protection uses public GitHub metadata after the worker returns. Walter compares the branch response with the archive commit. An unavailable or mismatched response defers prior resolutions for the branch check.

An opt-in Git history scan follows up to 10 first-parent commits beginning at the archive SHA. It reads a bounded page per commit and reuses the credential verifier on added lines in validated text hunks. Walter groups repeated credential evidence by value in memory and publishes only redacted commit locations and coverage gaps. The latest redacted Git history result is written alongside the repository baseline and stays outside current-tree classification and scoring.

Draft publishing is an explicit authenticated action for a verified finding. Each request carries the user's GitHub token in the HTTPS body. Walter forwards it only to the fixed GitHub REST API origin, keeps it out of scan state, and deduplicates in-flight work only when the credentials match. The host can optionally limit repositories. The backend checks the default branch against the scan commit, rereads the original Git blob and verifies the selected npm or dotenv edit before writing to a separate branch. A deterministic branch name and a lookup for an existing draft let a retry recover a partially completed publication.

An eligible upgrade for an operator-approved repository refetches the pinned archive. Walter updates only the direct dependency's exact manifest pin and lockfile records. It fetches integrity-checked public tarballs and calls OSV before launching the offline runner. The runner executes a clean npm install with lifecycle scripts disabled and runs the repository's test script in an ephemeral, network-disabled container. The server keeps the tested edit bytes private to the current job and rechecks both original Git blobs before publishing the two-file draft.

## Evidence and coverage

`backend/src/verification.mjs` runs a deterministic read-only controller. The candidate type selects the verifier. A flow check follows assignment and helper evidence until it reaches a request property, establishes an independent value, encounters unsupported behavior or exhausts eight evidence steps. Each candidate decision records a verdict, a stop reason and an ordered trace. The report records the snapshot, rule version, covered files and known gaps. Verified credentials establish the presence of a credential-like literal. Verified flow findings describe a source-to-argument path within the supported lexical model. The manifest verifier confirms the declared unrestricted version.

Only verified findings enter scoring and regression matching. Review and dismissal decisions appear separately in the browser, JSON and Markdown. An incomplete check for a rule defers unmatched active history for that rule across the repository, because an issue may have moved into an incompletely checked file. A prior finding from another rule version also stays open if its path remains present and its absence could be due to changed detection. The last scan's coverage and version are stored alongside the baseline. Failed scans leave the baseline intact.

## Accuracy checks

The production build runs the integration suite and the benchmark before packaging. The benchmark uses five labeled synthetic projects split by project into two development and three evaluation projects. `node backend/test/accuracy.mjs evaluation` prints the original and current counts per rule, precision, recall and the fraction of emitted candidates sent for review. The history gate checks seven successive snapshots including a restart, incomplete coverage, moves, removal, return and duplication. These fixtures measure regression behavior on a small known corpus. Production accuracy requires independent labels on representative repositories.

## Regression identity and score

A finding keeps a stable ID across verified moves within its repository and scan scope. Walter pairs current observations with history in three passes. Each pass accepts a unique pair and reserves both records before the next pass.

1. Match the original path-based fingerprint, which includes the rule, evidence and occurrence number within the file. It tolerates line shifts.
2. Match a digest of the complete file contents, rule evidence and occurrence. This can distinguish two files with identical findings when their surrounding contents differ and both files are renamed.
3. Match the remaining findings by path-independent evidence. Credentials use the rule and a digest of the detected value. Request flows use the request source, sink and tokenized arguments. Dependency findings use the manifest group and package name. A private-key header alone is too generic for this pass.

When a match changes paths, the JSON, Markdown and browser reports include the previous path. A copy at a second location gets a separate ID when the original is still present. Identical evidence with multiple remaining candidates can leave new and resolved entries. Substantial edits can change the evidence and start a new history.

Walter reads version 1 history files. An exact location match upgrades an older record. For a move, Walter can also recompute the older fingerprint using the current evidence and the previous path when the rule details identify a unique legacy candidate. A successful scan writes version 2.

| Previous state | Current state | Classification |
| --- | --- | --- |
| Never seen | Present | NEW |
| Present | Present | PERSISTENT |
| Present | Absent | RESOLVED |
| Previously resolved | Present | REGRESSION |

Resolved records remain in history for future comparisons. A resolution appears in the report where the transition occurred. History retains the last 30 scores. The score is the rounded value of `100 × exp(−penalty / 100)`. Active findings contribute 1, 5, 10 or 20 points of penalty by ascending severity. New and reintroduced findings have a multiplier of 1.5.

The hosted process writes history to `WALTER_DATA_DIR` on a persistent volume. The container uses `/var/lib/walter`. The JSON filename is a SHA-256 hash of the repository identity and scan scope. Each record stores its stable ID, current or last known path and line, redacted finding details, matching hashes, active status and last-seen revision. History is ordinary JSON readable by anyone with filesystem access. The job cache and full downloadable reports live in process memory.

## Operating limits

Scans accept up to 5,000 regular files after directory exclusions, 2 MiB per eligible text file, 32 MiB total eligible text and 64 MiB decompressed per remote archive. The lexical check supports up to 250,000 tokens per file and examines up to 256 tokens per call. A scan stops at 10,000 findings. Oversized or unreadable input fails the job so it cannot mark an earlier finding resolved on the basis of a partial scan.

The server downloads public source from GitHub. Validation, comparison and reporting run on the deployment host. Keep one instance per data volume and back up the volume to retain classifications when replacing a host.
