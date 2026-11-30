import { copyFile, mkdir } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
execFileSync(process.execPath, ['--test', 'backend/test/walter.test.mjs'], {cwd: root, stdio:'inherit'});
const files = ['backend/src/index.mjs', 'backend/src/source.mjs', 'backend/src/checks.mjs', 'backend/src/report.mjs',
  'backend/src/flows.mjs', 'backend/src/flow-links.mjs', 'backend/src/source-assets.mjs', 'backend/src/path-helpers.mjs', 'backend/src/verification.mjs',
  'backend/src/stored-flows.mjs', 'backend/src/file-effects.mjs', 'backend/src/imported-effects.mjs', 'backend/src/framework-flows.mjs',
  'backend/src/response-policy.mjs', 'backend/src/archive-flows.mjs', 'backend/src/library-flows.mjs',
  'backend/src/configuration.mjs', 'backend/src/programs.mjs', 'backend/src/scan-worker.mjs',
  'backend/src/remediation.mjs', 'backend/src/policy.mjs', 'backend/src/advisories.mjs',
  'backend/src/quality.mjs', 'backend/src/workflows.mjs',
  'backend/src/yaml-blocks.mjs', 'backend/src/infrastructure.mjs', 'backend/src/jsx.mjs', 'backend/src/regexp.mjs',
  'backend/src/branch-protection.mjs', 'backend/src/dependency-locks.mjs', 'backend/src/sbom.mjs', 'backend/src/git-history.mjs',
  'backend/src/dependency-upgrades.mjs', 'backend/src/upgrade-runner.mjs', 'backend/src/upgrade-sandbox.mjs',
  'backend/src/regression-watch.mjs',
  'frontend/index.html', 'frontend/app.js', 'frontend/style.css', 'frontend/public/logo.png'];
for (const file of files) {
  if (/\.(?:mjs|js)$/.test(file)) execFileSync(process.execPath, ['--check', join(root, file)], { stdio: 'inherit' });
}
for (const file of files) {
  const destination = join(root, 'dist', file);
  await mkdir(dirname(destination), { recursive: true });
  await copyFile(join(root, file), destination);
}
console.log('Built Walter. Run node dist/backend/src/index.mjs to start the distribution.');
