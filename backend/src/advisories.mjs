import { createHash } from 'node:crypto';
import { locationId } from './checks.mjs';
import { ruleVersion } from './verification.mjs';

export const advisoryRule = 'DEPENDENCY_ADVISORY';
const endpoint = 'https://api.osv.dev/v1/querybatch';
const maxVersions = 2_000;
const maxFindings = 2_000;
const maxDetails = 16;
const advisoryIdPattern = /^[a-z0-9][a-z0-9._-]{0,159}$/i;
const record = value => value && typeof value === 'object' && !Array.isArray(value);
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

async function boundedJson(response) {
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error('Advisory service unavailable.');
  }
  // Cap the decoded response as well as the request size.
  const chunks = [];
  let bytes = 0;
  for await (const chunk of response.body) {
    bytes += chunk.length;
    if (bytes > 2 * 1024 ** 2) throw new Error('Advisory response is too large.');
    chunks.push(Buffer.from(chunk));
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

async function query(fetchOsv, queries, signal) {
  const response = await fetchOsv(endpoint, { method: 'POST', redirect: 'error', signal,
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ queries }) });
  const { results } = await boundedJson(response);
  if (!Array.isArray(results) || results.length !== queries.length || results.some(result =>
    !record(result) || (result.next_page_token !== undefined && typeof result.next_page_token !== 'string') ||
    (result.vulns !== undefined && (!Array.isArray(result.vulns) ||
      result.vulns.some(item => typeof item?.id !== 'string' || !advisoryIdPattern.test(item.id))))))
    throw new Error('Advisory service returned an unexpected response.');
  return results;
}

export const stableVersion = /^(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})\.(?:0|[1-9]\d{0,8})$/;
const severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
export function compareVersions(a, b) {
  const left = a.split('.').map(Number);
  const right = b.split('.').map(Number);
  return left[0] - right[0] || left[1] - right[1] || left[2] - right[2];
}

export async function verifyUpgradeAdvisories(name, version, fetchOsv = fetch) {
  const [result] = await query(fetchOsv, [{package:{name, ecosystem:'npm'}, version}], AbortSignal.timeout(8_000));
  return !result.next_page_token && !result.vulns?.length;
}

function fixedBoundaries(affected, version) {
  if (!stableVersion.test(version)) return [];
  const fixes = new Set();
  for (const pkg of affected) {
    for (const range of Array.isArray(pkg.ranges) ? pkg.ranges : []) {
      if (!['SEMVER', 'ECOSYSTEM'].includes(range?.type) || !Array.isArray(range.events)) continue;
      let introduced = null;
      for (const event of range.events) {
        if (event?.introduced === '0' || stableVersion.test(event?.introduced ?? '')) {
          introduced = event.introduced;
          continue;
        }
        if (stableVersion.test(event?.fixed ?? '') && introduced !== null &&
            (introduced === '0' || compareVersions(version, introduced) >= 0) && compareVersions(version, event.fixed) < 0)
          fixes.add(event.fixed);
        // A limit, last affected version, or fix ends the open interval.
        introduced = null;
      }
    }
  }
  return [...fixes].sort(compareVersions).slice(0, 8);
}

async function enrichFindings(findings, fetchOsv) {
  const grouped = Map.groupBy(findings, finding => finding.advisoryId);
  const ids = [...grouped.keys()].slice(0, maxDetails);
  const signal = AbortSignal.timeout(5_000);
  let detailsRead = 0;
  for (let index = 0; index < ids.length && !signal.aborted; index += 4) {
    await Promise.all(ids.slice(index, index + 4).map(async id => {
      try {
        const response = await fetchOsv('https://api.osv.dev/v1/vulns/' + encodeURIComponent(id), {
          redirect: 'error', signal, headers: { Accept: 'application/json' }
        });
        const detail = await boundedJson(response);
        if (detail?.id !== id || !Array.isArray(detail.affected) || detail.withdrawn) return;
        detailsRead++;
        for (const finding of grouped.get(id)) {
          const packages = detail.affected.filter(item => item?.package?.ecosystem === 'npm' &&
            item.package.name === finding.packageName);
          if (!packages.length) continue;
          const published = packages.map(item => item.database_specific?.severity).filter(level => severities.includes(level));
          const overall = detail.database_specific?.severity;
          if (!published.length && severities.includes(overall)) published.push(overall);
          if (published.length) finding.severity = severities[Math.max(...published.map(level => severities.indexOf(level)))];
          const fixedVersions = fixedBoundaries(packages, finding.packageVersion);
          if (fixedVersions.length) finding.fixedVersions = fixedVersions;
        }
      } catch { /* A missing detail record does not invalidate the original version match. */ }
    }));
  }
  return { detailsRead, distinctAdvisories: grouped.size };
}

export async function checkAdvisories(inspected, fetchOsv = fetch, onProgress) {
  const locked = inspected.lockedDependencies;
  const issues = new Map(locked.issues.map(({ filePath, reasons }) => [filePath, new Set(reasons)]));
  function gap(path, reason) {
    if (!issues.has(path)) issues.set(path, new Set());
    issues.get(path).add(reason);
  }
  for (const component of locked.components.slice(maxVersions))
    for (const path of component.paths) gap(path, 'The advisory version limit was reached.');
  const candidates = locked.components.slice(0, maxVersions).map(({name, version, paths}) =>
    ({ query: { package: { name, ecosystem: 'npm' }, version }, paths, ids: new Set() }));

  let checked = 0, failed = false;
  const progress = phase => onProgress?.({ phase, checkedVersions: checked, selectedVersions: candidates.length });
  progress('versions');
  const signal = AbortSignal.timeout(12_000);
  async function checkBatch(batch) {
    let pending = batch.map(candidate => ({ candidate }));
    try {
      for (let page = 0; page < 3 && pending.length; page++) {
        const results = await query(fetchOsv, pending.map(({ candidate, token }) =>
          token ? { ...candidate.query, page_token: token } : candidate.query), signal);
        pending = pending.flatMap(({ candidate }, index) => {
          const result = results[index];
          for (const advisory of result.vulns ?? []) candidate.ids.add(advisory.id);
          if (result.next_page_token) return [{ candidate, token: result.next_page_token }];
          candidate.checked = true;
          checked++;
          return [];
        });
        progress('versions');
      }
    } catch { failed = true; }
  }
  const batchSize = 100, concurrentBatches = 3;
  for (let i = 0; i < candidates.length && !signal.aborted; i += batchSize * concurrentBatches) {
    const batches = [];
    for (let start = i; start < Math.min(candidates.length, i + batchSize * concurrentBatches); start += batchSize)
      batches.push(checkBatch(candidates.slice(start, start + batchSize)));
    await Promise.all(batches);
  }

  const added = [];
  const patchedBases = new Set((locked.patches ?? []).map(({filePath,name,version}) => JSON.stringify([filePath,name,version])));
  for (const item of candidates) {
    if (!item.checked) for (const path of item.paths) gap(path, 'Some advisory lookups did not finish.');
    for (const path of item.paths) {
      for (const advisoryId of item.ids) {
        if (added.length >= maxFindings || inspected.findings.length + inspected.candidateDecisions.length >= 10000) {
          gap(path, 'The advisory finding limit was reached.');
          break;
        }
        const { package: { name: packageName }, version: packageVersion } = item.query;
        const patched = patchedBases.has(JSON.stringify([path,packageName,packageVersion]));
        const evidence = [packageName, packageVersion, advisoryId];
        const id = locationId(path, advisoryRule, evidence, 0);
        const verification = { verdict: 'VERIFIED', ruleVersion,
          reason: patched ? 'OSV matched the registry base version. The effect of the Yarn compatibility patch requires review.' :
            'OSV reported an advisory for this locked version.',
          trace: [{ action: patched ? 'Verify the Yarn patch locator against the exact registry base' :
            'Read exact npm ecosystem package version from the lockfile' }, { action: 'Match package and version against OSV' }] };
        const finding = { id, filePath: path, findingType: advisoryRule, severity: 'UNKNOWN', packageName, packageVersion,
          advisoryId, description: packageName + ' ' + packageVersion + ' matches ' + advisoryId + '.',
          richSolution: 'Review the advisory and test a supported version before updating the lockfile.', verification };
        inspected.findings.push(finding);
        inspected.identities.set(id, { evidence, occurrence: 0, moveKey: digest([advisoryRule, ...evidence]) });
        added.push(finding);
      }
    }
  }
  for (const path of new Set([...locked.lockfiles.map(file => file.path), ...issues.keys()])) {
    const reasons = issues.get(path);
    inspected.coverage.push({ filePath: path, completed: reasons ? [] : [advisoryRule],
      gaps: reasons ? [{ rule: advisoryRule, reasons: [...reasons] }] : [] });
  }
  const status = failed && !checked ? 'UNAVAILABLE' : issues.size ? 'PARTIAL' : locked.status === 'NO_LOCKFILE' ? 'NO_LOCKFILE' : 'COMPLETE';
  if (added.length) progress('details');
  const details = await enrichFindings(added, fetchOsv);
  inspected.advisories = { status, checkedVersions: checked, selectedVersions: candidates.length, matches: added.length, ...details };
}
