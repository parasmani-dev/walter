# Walter

Scan a public GitHub repository for security issues and check whether your fixes worked. Walter runs on your PC and public scans need no API key.

## Start Walter on Windows

Install Git and Node.js 22.13 or newer. Then run these commands in PowerShell.

```powershell
git clone https://github.com/parasmani-dev/walter.git
Set-Location walter
npm.cmd run start:local
```

Open [Walter on localhost](http://127.0.0.1:3000). Keep PowerShell open while you scan. Press `Ctrl+C` to stop Walter.

## Scan a repo and check a fix

```mermaid
flowchart TD
    A["Start Walter"] --> B["Run a full security scan"]
    B --> C["Open a finding and read its evidence"]
    C --> D["Fix it and push to the default branch"]
    D --> E["Run a regression check and look under Resolved"]
```

1. Enter `parasmani-dev/walter` to try a scan, or enter your own public repo as `owner/repository`. Select **Full security scan**, then **Start scan**.
2. Open a finding under **Findings** to see the file, line, and evidence. Select a file in **Repository structure** to narrow the report. Use **Download summary** to save a copy.
3. Apply a verified fix in your repository and push it to the default branch. For example, if Walter flags disabled npm certificate verification, set `strict-ssl=true` in `.npmrc`.
4. Select **New scan**, enter the same repository, and run **Regression check**. Change the **Findings** filter to **Resolved** to see whether Walter confirmed the fix.

The screenshots below show a demo repository.

![Walter showing the current scan stage and completed backend checks](docs/images/scan-progress.png)

![Walter demo report showing the release gate, priority findings, and expandable repository tree](docs/images/scan-report.png)

## Watch `main` automatically

Add this line to `.env.local` in the Walter folder. Replace `owner/repository` with your public repo.

```dotenv
WALTER_WATCH_REPOSITORY=owner/repository
```

Restart Walter with `npm.cmd run start:local`. It checks `main` at startup and every five minutes while running. Use **Open latest automatic scan** on the home page when a report is ready. Keep `.walter-data` to reuse your scan history after a restart.

```mermaid
flowchart TD
    A["Start Walter with the watcher enabled"] --> B["Read the latest commit on main"]
    B --> C{"Already scanned this commit?"}
    C -->|No| D["Scan the commit and save the report"]
    C -->|Yes| E["Wait five minutes"]
    D --> E
    E --> B
```

## Run other checks

| I want to | Do this |
| --- | --- |
| Check dependencies for known vulnerabilities | Add `WALTER_ADVISORY_LOOKUP=1` to `.env.local`, restart Walter, and run **Dependency check**. Open **Dependency inventory** or use **More exports → CycloneDX SBOM**. |
| Check recent commits for exposed credentials | Select **Check the last 10 commits for exposed credentials** before a full scan. Open **Git history credential scan** in the report. |
| Open a draft fix PR | Expand an eligible finding and select **Open draft PR**. Enter your own GitHub token with **Contents** and **Pull requests** write access to that repository. |

[Configuration, API, and benchmarks](docs/reference.md) · [Scanner architecture](ARCHITECTURE.md)
