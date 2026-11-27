# Walter release plan

| Phase | Work | Release check |
| --- | --- | --- |
| 1. Dependency advisories | Match deduplicated public npm versions from lockfiles against the optional OSV API. Record stale and incomplete coverage. | A known version produces a match. An outage preserves active history across restart. A clean scan can resolve the issue. |
| 2. Draft fixes | Verify the supported npm and production dotenv edits, show a preview, and open a draft through GitHub after approval. | Tests confirm exact line changes, stale-commit rejection, repository allowlisting and retry without duplicate drafts. |
| 3. Package and verify | Build the hosted container and run the integration and accuracy suites. | Run an authenticated scan twice with a container restart on the same history volume. Confirm the second scan sees the first. |
| 4. Publish | Deploy the verified image to an authorized HTTPS host with a persistent volume. Have the tester supply their own repository-scoped GitHub token for the draft. | Check health and authenticated access at the public URL. Confirm restart persistence and open one authorized draft PR in the test repository. |

Phases 1 and 2 can be exercised without write credentials using the test fixtures. Phase 4 needs a configured remote destination. A live draft test also needs a repository-scoped credential and a repository approved for that test.

Independent production accuracy evaluation should use labeled repositories from the intended deployment population and report per-rule precision, recall, review counts and incomplete coverage. Model-guided investigation and runtime verification remain follow-on work. Runtime verification needs an isolated execution environment and a defined set of approved tests for the target repository.
