# Walter product requirements

Walter gives developers a hosted security review of a repository and tracks issues across successive scans. Users open the service in a browser. The deployment runs the project's own orchestration, analysis and persistence code on Node.js.

| Capability | Expected behavior |
| --- | --- |
| Repository input | Accept a public GitHub repository URL or owner/repository shorthand. |
| Security checks | Report possible hardcoded credentials with redacted values and identify supported request-data flows in JavaScript and TypeScript. |
| Dependency review | List declared packages and version specifications, flag unrestricted versions, and disclose advisory coverage. |
| Scan history | Classify findings as new, persistent, resolved or reintroduced across successful scans. Persist comparison state across service restarts. |
| Reporting | Show job progress, source inventory, severity, findings, review guidance, score and history. Provide printable, JSON and Markdown reports. |
| Failure handling | Explain invalid inputs, source failures and size limits. Preserve the prior baseline on failure. |
| Deployment | Serve a shared team over authenticated HTTPS, with one scan process and a persistent server volume. Support building and testing from a clean checkout without installing application packages. |

Selection of any external model or advisory API is deferred. The current scope and analysis limits are documented in [ARCHITECTURE.md](ARCHITECTURE.md).
