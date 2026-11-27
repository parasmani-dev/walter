# Walter and related public repositories

Reviewed 26 November 2026. This is a comparison of documented capabilities and Walter's tested behavior. Detection accuracy and scan speed require a common labeled corpus and comparable execution settings.

| Public project | How it works | How Walter compares |
| --- | --- | --- |
| Semgrep Community Edition | Matches structural code patterns with a rule language, a public rules repository and SARIF reporting. | Walter uses the Node parser, a bounded request-flow verifier and declarative JSON policies. Semgrep CE has broader language and code-rule coverage. Walter tracks verified finding identities across scans and presents review reasons. [Semgrep repository](https://github.com/semgrep/semgrep), [Community Edition rules](https://github.com/semgrep/semgrep-rules), [reporting](https://semgrep.dev/products/community-edition) |
| Trivy | Combines secret, vulnerability, misconfiguration and license scans across repositories and other targets. It has dedicated infrastructure configuration checks and supports SARIF. | Walter brings JavaScript findings, configuration flags, npm advisories and history into a hosted browser report. Trivy covers more ecosystems and infrastructure formats. [Trivy repository](https://github.com/aquasecurity/trivy), [repository scanning](https://trivy.dev/docs/latest/guide/target/repository/), [reporting](https://trivy.dev/docs/latest/guide/configuration/reporting/) |
| Gitleaks | Detects secret patterns across Git history, directories or input streams. It supports a baseline report and SARIF. | Walter checks credentials in a scanned snapshot and records new, persistent, resolved and returning findings between successful scans. Gitleaks can search historical commits outside Walter's snapshot scope. [Gitleaks repository](https://github.com/gitleaks/gitleaks) |
| OSV-Scanner | Matches dependency information to the OSV database across supported ecosystems. Its output includes fixed versions and severity when available. Guided dependency upgrades are experimental. | Walter queries OSV with exact public npm versions from supported lockfiles. It records coverage gaps and preserves prior findings through lookup outages. Advisory identifiers link to OSV. Walter's automatic edits are limited to verified configuration fixes. [OSV-Scanner repository](https://github.com/google/osv-scanner), [output](https://google.github.io/osv-scanner/output/), [guided remediation](https://google.github.io/osv-scanner/experimental/guided-remediation/) |
| Dependabot Core | Checks package versions and can generate dependency-update pull requests with ecosystem-specific update logic. | Walter's browser lets a reviewer open a draft PR for a verified configuration edit with their own GitHub token. Dependabot is designed for dependency updates, including manifest and lockfile changes. [Dependabot Core](https://github.com/dependabot/dependabot-core) |
| OpenSSF Scorecard | Checks supply-chain practices such as workflow token permissions and branch protection. | Walter checks explicit workflow-wide write access in the source snapshot and tracks the declaration over time. Scorecard evaluates broader repository settings and practices. [Scorecard checks](https://github.com/ossf/scorecard/blob/main/docs/checks.md) |

## Improvements implemented

- **SARIF 2.1.0** exports active verified findings with rule IDs, paths, available line numbers and stable fingerprints. It is available from the browser and authenticated API after a complete scan. [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)
- **Release gate** gives CI a pass, blocked or incomplete result. The default policy checks all active verified high and critical findings and known dependency advisories. A caller can select introduced findings or require a specific scanned commit. Partial coverage prevents a passing result.
- **GitHub Actions configuration** flags explicit workflow-wide `permissions: write-all` and explains which declaration triggered the finding. An ambiguous declaration goes to review. [GitHub workflow permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions)

## Remaining coverage

The next comparisons to measure are secret detection across Git history, configuration coverage beyond the current file formats, and safe dependency-upgrade verification. Use the same repository snapshots and labels for each supported feature, and report false alarms and missed findings by rule.

The [implementation plan](improvement-plan.md) tracks the gaps across all six projects and records the latest TypeScript, workflow and advisory milestones.
