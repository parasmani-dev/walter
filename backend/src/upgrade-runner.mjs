import { execFile, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';

export function dockerUpgradeRunner(image) {
  if (!image) return undefined;
  if (!/^[a-z\d][\w./:@-]{0,220}$/i.test(image)) throw new Error('Set WALTER_UPGRADE_IMAGE to the local Walter runner image.');
  return input => new Promise(resolve => {
    const name = 'walter-upgrade-' + randomUUID();
    const child = spawn('docker', ['run', '--rm', '--name', name, '--pull=never', '--log-driver=none', '--interactive',
      '--network=none', '--read-only', '--tmpfs', '/tmp:rw,exec,nosuid,nodev,size=256m,mode=1777',
      '--user', '1000:1000', '--cap-drop=ALL', '--security-opt=no-new-privileges',
      '--memory=384m', '--memory-swap=384m', '--pids-limit=64', '--cpus=1',
      '--entrypoint', 'node', image, '/app/backend/src/upgrade-sandbox.mjs'], { stdio:['pipe','ignore','ignore'] });
    const deadline = setTimeout(() => child.kill('SIGKILL'), 90_000);
    child.stdin.on('error', () => child.kill('SIGKILL'));
    child.on('error', () => child.stdin.destroy());
    child.once('close', code => {
      clearTimeout(deadline);
      if (code === 0) resolve(true);
      else execFile('docker', ['rm','-f',name], {timeout:5_000}, () => resolve(false));
    });
    child.stdin.end(JSON.stringify(input));
  });
}
