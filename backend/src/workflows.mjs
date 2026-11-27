import { blockDocuments } from './yaml-blocks.mjs';

export const actionsLockPath = '.github/workflows/actions.lock';
const keyOnly = /^(?:[\w-]+|"[\w-]+"|'[\w-]+'):[ \t]*(?:#.*)?$/;
const jobsKey = /^(?:jobs|"jobs"|'jobs'):[ \t]*(?:#.*)?$/;
const stepsKey = /^(?:steps|"steps"|'steps'):[ \t]*(?:#.*)?$/;
const literalUses = /^(?:uses|"uses"|'uses')[ \t]*:[ \t]*(["']?)([\w.-]+\/[\w.-]+(?:\/[\w.-]+)*)@([\w./-]+)\1(?:[ \t]+#.*)?[ \t]*$/;
const reusablePath = /\/\.github\/workflows\/[^/]+\.ya?ml$/;

// Recognize the ordinary block-mapped job and step shape. Leave other YAML
// constructs to a parser with full workflow-schema support.
export function unpinnedReferences(lines) {
  let inJobs = false, inJob = false, inSteps = false;
  let jobIndent, fieldIndent, itemIndent, stepFieldIndent, multilineQuote, blockIndent;
  const references = [];
  function record(content, lineNumber, reusable) {
    const match = literalUses.exec(content);
    if (!match || match[2].length > 180 || /^[a-f0-9]{40}$/i.test(match[3]) ||
      reusablePath.test(match[2]) !== reusable) return;
    references.push({ target: match[2], ref: match[3], lineNumber, reusable });
  }
  for (const [index, raw] of lines.entries()) {
    const line = raw.replace(/\r$/, '');
    const content = line.trimStart();
    if (multilineQuote) {
      if (containsClosingQuote(line, multilineQuote)) multilineQuote = undefined;
      continue;
    }
    if (!content || content.startsWith('#')) continue;
    const indent = line.length - content.length;
    if (line.slice(0, indent).includes('\t')) continue;
    if (blockIndent !== undefined) {
      if (indent > blockIndent) continue;
      blockIndent = undefined;
    }
    const block = /^(-[ \t]+)?(?:[\w-]+|"[\w-]+"|'[\w-]+')[ \t]*:[ \t]*[|>][1-9+-]{0,2}[ \t]*(?:#.*)?$/.exec(content);
    if (block) blockIndent = indent + (block[1]?.length ?? 0);
    const opened = /^(?:-[ \t]+)?(?:[\w-]+|"[\w-]+"|'[\w-]+')[ \t]*:[ \t]*(["'])(.*)$/.exec(content);
    if (opened && !containsClosingQuote(opened[2], opened[1])) multilineQuote = opened[1];
    if (indent === 0) {
      inJobs = jobsKey.test(content);
      inJob = false;
      jobIndent = undefined;
      continue;
    }
    if (!inJobs) continue;
    jobIndent ??= indent;
    if (indent === jobIndent) {
      inJob = keyOnly.test(content);
      inSteps = false;
      fieldIndent = undefined;
      continue;
    }
    if (!inJob || indent <= jobIndent) continue;
    fieldIndent ??= indent;
    const item = /^-[ \t]+/.exec(content);
    if (inSteps && item && indent >= fieldIndent) {
      itemIndent ??= indent;
      if (indent === itemIndent) {
        stepFieldIndent = indent + item[0].length;
        record(content.slice(item[0].length), index + 1, false);
      }
      continue;
    }
    if (indent === fieldIndent) {
      inSteps = stepsKey.test(content);
      itemIndent = stepFieldIndent = undefined;
      record(content, index + 1, true);
    } else if (inSteps && indent === stepFieldIndent) {
      record(content, index + 1, false);
    }
  }
  return references;
}

function containsClosingQuote(text, quote) {
  for (let index = 0; index < text.length; index++) {
    if (quote === '"' && text[index] === '\\') { index++; continue; }
    if (text[index] !== quote) continue;
    if (quote === "'" && text[index + 1] === "'") { index++; continue; }
    return true;
  }
  return false;
}

export function workflowLock(text) {
  if (text === undefined) return null;
  const docs = blockDocuments(text);
  if (docs.length !== 1 || docs[0].unsupported) return null;
  const entries = new Map(docs[0].entries.map(entry => [JSON.stringify(entry.path), entry]));
  const at = (...path) => entries.get(JSON.stringify(path));
  const mapValue = entry => entry?.raw === '' || entry?.raw === '{}';
  if (at('version')?.value !== 'v0.0.3' || !mapValue(at('workflows')) || !mapValue(at('dependencies'))) return null;
  const workflows = new Map();
  for (const entry of docs[0].entries) {
    const [section, path, index] = entry.path;
    if (section !== 'workflows') continue;
    if (entry.path.length === 2) {
      if (entry.raw !== '' && entry.raw !== '[]') return null;
      workflows.set(path, new Set());
    }
    if (entry.path.length === 3 && Number.isInteger(index)) workflows.get(path)?.add(entry.value);
  }
  return {
    check(path, target, ref) {
      const declared = workflows.get(path);
      const identity = target + '@' + ref;
      if (!declared) return 'This workflow is missing from the dependency lockfile.';
      if (!declared.has(identity)) return 'The workflow lockfile does not list this action reference.';
      const lockedRef = at('dependencies', identity, 'ref')?.value;
      const commit = at('dependencies', identity, 'commit')?.value;
      const ownerId = at('dependencies', identity, 'owner_id')?.value;
      const repoId = at('dependencies', identity, 'repo_id')?.value;
      if (lockedRef !== ref || !/^sha1-[a-f0-9]{40}$/i.test(commit ?? '') ||
          !/^[1-9]\d*$/.test(ownerId ?? '') || !/^[1-9]\d*$/.test(repoId ?? ''))
        return 'The action reference has an incomplete or mismatched lock entry.';
      return null;
    }
  };
}
