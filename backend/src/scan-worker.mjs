import { Worker, parentPort, workerData } from 'node:worker_threads';
import { inspect } from './checks.mjs';
import { inventoryLockfiles } from './dependency-locks.mjs';

if (parentPort) {
  try {
    const { source, mode } = workerData;
    const result = inspect(source, mode, { programs: true });
    if (source.dependencyLocks) result.lockedDependencies = inventoryLockfiles(source);
    parentPort.postMessage({ result });
  }
  catch (error) { parentPort.postMessage({ error: error.message }); }
}

export async function analyzeSnapshot(source, mode) {
  const worker = new Worker(new URL(import.meta.url), {
    workerData: { source, mode },
    env: {},
    execArgv: ['--experimental-vm-modules', '--disable-warning=ExperimentalWarning'],
    resourceLimits: { maxOldGenerationSizeMb: 256 }
  });
  let timeout;
  try {
    return await new Promise((resolve, reject) => {
      timeout = setTimeout(() => reject(new Error('Analysis exceeded its time budget. Select a smaller repository.')), 45_000);
      worker.once('error', reject);
      worker.once('exit', () => reject(new Error('The analysis worker stopped before publishing a result.')));
      worker.once('message', ({ result, error }) => error ? reject(new Error(error)) : resolve(result));
    });
  } finally {
    clearTimeout(timeout);
    await worker.terminate();
  }
}
