import { decide } from './verification.mjs';
import { createHash } from 'node:crypto';

export const policyPath = '.walter-policy.json';
const name = /^[a-z][a-z0-9_-]{0,47}$/;
const property = /^[\w$-]{1,64}$/;
const path = /^(?:[\w.-]+\/)*[\w.-]+\.json$/;
const scalar = value => value === null || ['string', 'number', 'boolean'].includes(typeof value);

function parse(text) {
  try { return { value: JSON.parse(text.replace(/^\uFEFF/, '')) }; }
  catch { return { invalid: true }; }
}

function valid(check) {
  return check && typeof check.id === 'string' && name.test(check.id) &&
    typeof check.file === 'string' && check.file.length <= 240 && path.test(check.file) && check.file !== policyPath &&
    check.file.split('/').every(part => !['.', '..'].includes(part)) &&
    Array.isArray(check.key) && check.key.length > 0 && check.key.length <= 8 &&
    check.key.every(key => typeof key === 'string' && property.test(key)) &&
    (!Object.hasOwn(check, 'equals') || scalar(check.equals));
}

export function inspectPolicy(text, files, paths, emit) {
  const policy = parse(text).value;
  const checked = new Set();
  if (policy?.version !== 1 || !Array.isArray(policy.checks) || policy.checks.length > 32 ||
      !policy.checks.every(valid) || new Set(policy.checks.map(check => check.id)).size !== policy.checks.length) {
    const description = 'The repository policy has an invalid format or duplicate check IDs.';
    emit(['policy-format'], {findingType: 'POLICY_VIOLATION', severity: 'LOW', ruleId: 'INVALID_WALTER_POLICY',
      description, richSolution: 'Correct the policy format and rerun the scan.'}, decide(function* () {
      yield {action: 'Validate the declarative policy schema'};
      return ['NEEDS_REVIEW', description];
    }()));
    return checked;
  }
  const parsed = new Map();
  for (const check of policy.checks) {
    const compare = Object.hasOwn(check, 'equals');
    const key = createHash('sha256').update(JSON.stringify([check.id, check.file, check.key, compare, check.equals])).digest('hex');
    checked.add(key);
    if (!parsed.has(check.file)) {
      const file = files.get(check.file);
      parsed.set(check.file, file === undefined ? { invalid: paths.has(check.file) } : parse(file));
    }
    const target = parsed.get(check.file);
    let value = target.value;
    let exists = true;
    for (const key of check.key) {
      if (value === null || typeof value !== 'object' || !Object.hasOwn(value, key)) {
        exists = false;
        break;
      }
      value = value[key];
    }
    if (!target.invalid && exists && (!compare || value === check.equals)) continue;
    const description = 'Repository policy ' + check.id + (target.invalid ? ' needs review.' : ' found a configuration mismatch.');
    emit([key], {findingType: 'POLICY_VIOLATION', severity: 'LOW', ruleId: check.id, policyKey: key,
      targetPath: check.file, description, richSolution: 'Review this JSON setting against the repository policy.'}, decide(function* () {
      yield {action: 'Read the declared JSON configuration key'};
      if (target.invalid) return ['NEEDS_REVIEW', 'The policy target could not be read as strict JSON.'];
      yield {action: compare ? 'Compare the setting with the declared value' : 'Check that the setting exists'};
      return ['VERIFIED', exists ? 'The configuration does not match the repository policy.' : 'The required configuration key is absent.'];
    }()));
  }
  return checked;
}
