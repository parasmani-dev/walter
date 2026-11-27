# Walter phased implementation plan

## Goal and starting point

Improve Walter's ability to verify repository findings and produce reviewable fixes. The [six-project comparison](comparison.md) establishes the gaps against Semgrep CE, Trivy, OpenSSF Scorecard, OSV-Scanner, Gitleaks and Dependabot Core.

Walter has source and configuration checks, lockfile advisory matching, regression history, SARIF and CycloneDX exports, a CI gate and draft PRs for selected configuration fixes. [Phase results](phase-results.md)

The plan uses Walter's own analysis, reporting and history code. Public scans run without user credentials. A user supplies their own scoped GitHub token when publishing a draft PR. Repository content stays read-only during analysis.

## Phase 0 · Baseline and test data

**Status** · Added and ran a fixed synthetic development and evaluation corpus. A shared real-repository comparison is still open. [Phase results](phase-results.md)

- **Build** · Record the current findings and runtime on a fixed set of labeled snapshots. Include genuine findings, safe look-alikes, ambiguous cases, duplicates, file moves and incomplete scans. Keep evaluation repositories separate from development fixtures.
- **Verify** · Publish true positives, false positives, missed findings, review counts, coverage gaps and duration by check. Use the same snapshots, rule scope and execution settings when comparing compatible tools. Keep Git history measurements tied to the same commit window.
- **Done when** · The baseline is reproducible and every later phase can show which outcomes changed. Existing integration tests continue to pass.

## Phase 1 · JavaScript and TypeScript analysis

**Status** · Added typed data flow, simple braced branch joins, safer binding handling, and syntax, import and expression checks for JSX and TSX. Broader control-flow analysis remains open. [Phase results](phase-results.md)

- **Build** · Extend the existing request-flow verifier in order of confidence. Start with typed assignments, reassignment, shadowing and control-flow joins. Add JSX and TSX cases after their syntax and source locations can be handled reliably.
- **Verify** · For each supported case, test a real flow and a safe look-alike. Confirm that overwrites, shadowed variables and unsupported transforms produce the expected verdict. Record the source, destination and relevant assignments in verified findings.
- **Done when** · The new labeled cases pass, existing supported cases retain their verdicts and incomplete analysis preserves the prior finding history.
- **Comparison** · Closes specific verification gaps against Semgrep CE. [Semgrep CE repository](https://github.com/semgrep/semgrep)

## Phase 2 · CI workflows and infrastructure configuration

**Status** · Added exact workflow lockfile entry checks, source-level privileged-container checks for Compose and Kubernetes, and the optional public GitHub default-branch protection check. Broader infrastructure coverage remains open. [Phase results](phase-results.md)

- **Build first** · Verify that each workflow step is covered by its GitHub Actions dependency lockfile entry and recorded commit. Keep checking reusable workflow references directly. Add optional read-only GitHub checks for branch protection, with a coverage reason when access is unavailable.
- **Build next** · Add source checks for supported Docker Compose and Kubernetes settings. Start with explicit privileged containers and other settings that can be confirmed from the file. Use separate fixtures for each file format and for ambiguous input.
- **Done when** · Pinned and correctly locked steps pass, missing or mismatched entries are reported with evidence, and unsupported syntax goes to review. Infrastructure findings point to the exact setting and safe fixtures stay clear.
- **Comparison** · Narrows the workflow and configuration coverage gaps against OpenSSF Scorecard and Trivy. [Scorecard checks](https://github.com/ossf/scorecard/blob/main/docs/checks.md), [Trivy configuration scanning](https://trivy.dev/docs/dev/docs/scanner/misconfiguration/)

## Phase 3 · Dependency coverage and component inventory

**Status** · Exact package matching covers npm and shrinkwrap formats 2 and 3, single-document pnpm format 9, Yarn Classic v1 and Yarn v4 lockfile format 8. CycloneDX 1.6 exports supported registry components with their lockfile evidence and coverage status. [Phase results](phase-results.md)

- **Build** · Extend exact-version extraction to a supported pnpm lockfile format first, then add Yarn as a separate milestone. Record package identity and source for direct and transitive dependencies. Add CycloneDX export from verified components.
- **Verify** · Test nested dependencies, multiple installed versions, workspaces, stale manifests and unsupported formats. Test advisory-service outages and validate the exported inventory against the selected CycloneDX schema.
- **Done when** · Supported lockfiles yield the expected inventory and advisory results. Coverage gaps stay visible, and incomplete lookups preserve active advisory history. The component export distinguishes incomplete inventory.
- **Comparison** · Narrows the lockfile and component inventory gaps against OSV-Scanner and Trivy. [OSV-Scanner repository](https://github.com/google/osv-scanner), [Trivy repository](https://github.com/aquasecurity/trivy)

## Phase 4 · Credential exposure in Git history

**Status** · Implemented an opt-in first-parent scan with redacted historical findings, bounded coverage and independent current-tree results. [Phase results](phase-results.md)

- **Build** · Add an opt-in scan over a bounded commit window beginning at a specific revision. Reuse Walter's credential checks for added lines. Record the commit and file path with a redacted finding. Give history results their own report so they leave current-tree classifications intact.
- **Verify** · Use synthetic commits that introduce, move and remove a test credential. Include comments, placeholders, duplicate appearances and incomplete patches. Check that raw values are absent from output, exports and persisted history.
- **Done when** · A value removed from the current tree can still be traced to its earlier commit, and the report shows the exact window and any coverage gaps.
- **Comparison** · Adds bounded historical coverage in the area handled by Gitleaks. [Gitleaks repository](https://github.com/gitleaks/gitleaks)

## Phase 5 · Verified dependency-upgrade drafts

**Status** · Implemented draft upgrades for supported direct npm dependencies in approved repositories, with exact lockfile evidence, advisory checks, isolated tests and user-token publishing. [Phase results](phase-results.md)

- **Build** · Start with a direct npm dependency and one supported project layout. Use Phase 3's version evidence to propose a candidate upgrade. Resolve the manifest and lockfile in an isolated runner with package lifecycle scripts disabled during resolution. Run project-approved tests in that environment and recheck advisory matches.
- **Verify** · Cover compatible upgrades, peer dependency conflicts, test failures, stale base commits and retries. Check that the candidate removes the target advisory and that changed dependencies contain no newly matched advisories under the enabled lookup.
- **Done when** · The reviewer can see the exact manifest and lockfile changes, test results and advisory evidence before opening a draft. Unsupported updates return to review. The draft uses the reviewer's scoped GitHub token.
- **Comparison** · Implements a first direct-dependency workflow toward the update coverage of Dependabot Core. [Dependabot Core](https://github.com/dependabot/dependabot-core)

## Phase 6 · Local release and verification

**Status** · The release image and persistent-volume rehearsal passed. The current release target is Windows localhost. [Phase results](phase-results.md)

- **Package** · Build the Windows-local distribution and run the scanner tests after each completed phase.
- **Verify locally** · Start Walter on the Windows loopback address. Confirm the scan page, public repository scan and regression history after replacing the process. Draft PR verification uses an approved test repository and the tester's token.
- **Publish results** · Share the coverage matrix, per-check benchmark counts and known limits. Apply the comparison procedure from Phase 0 before making any claim about relative detection accuracy.
- **Done when** · The Windows user can open the loopback URL and scan a repository, and saved history survives restarting Walter.

## Execution order

Run Phase 0 before expanding the engine. Then implement Phases 1 and 2, followed by Phase 3. Phase 4 can progress alongside dependency coverage once its history fixtures are ready. Phase 5 depends on Phase 3 and an isolated validation runner. Repeat the Phase 6 local checks before releasing later milestones.

Model-guided review can follow the verified evidence pipeline after an API is selected. It has a separate scope and acceptance criteria from these phases.
