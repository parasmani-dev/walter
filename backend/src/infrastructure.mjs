import { blockDocuments } from './yaml-blocks.mjs';
import { decide } from './verification.mjs';

const composePath = /(?:^|\/)(?:docker-)?compose(?:[.-][\w.-]+)?\.ya?ml$/i;
const containerFields = new Set(['containers', 'initContainers', 'ephemeralContainers']);
const workloads = new Set(['Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet']);
const yaml = /\.ya?ml$/i;
const imageName = /^(?:[a-z\d][a-z\d.-]*(?::\d{1,5})?\/)?(?:[a-z\d]+(?:[._-]+[a-z\d]+)*\/)*[a-z\d]+(?:[._-]+[a-z\d]+)*(?::[\w][\w.-]{0,127})?$/;

export function inspectMutableImage(value, emit, ruleId, lineNumber, setting) {
  if (value.length > 255 || value === 'scratch' || !imageName.test(value)) return;
  const description = 'A container image uses a mutable tag.';
  const verification = decide(function* () {
    yield { action: 'Read the literal container image reference in its declared scope', lineNumber };
    return ['VERIFIED', 'The image uses an explicit tag or the implicit latest tag.'];
  }());
  emit(setting ? [ruleId, setting] : [ruleId], { findingType:'CONFIGURATION', ruleId, severity:'LOW',
    lineNumber, setting, description, richSolution:'Pin the image to a reviewed digest and update it through normal review.' }, verification);
}

function podPath(entries) {
  const kind = entries.find(entry => entry.path.length === 1 && entry.path[0] === 'kind')?.value;
  const version = entries.find(entry => entry.path.length === 1 && entry.path[0] === 'apiVersion')?.value;
  if (version === 'v1' && kind === 'Pod') return ['spec'];
  if ((version === 'apps/v1' && workloads.has(kind)) || (version === 'v1' && kind === 'ReplicationController') ||
      (version === 'batch/v1' && kind === 'Job')) return ['spec', 'template', 'spec'];
  if (version === 'batch/v1' && kind === 'CronJob') return ['spec', 'jobTemplate', 'spec', 'template', 'spec'];
  return null;
}

export function inspectInfrastructure(file, emit, gap) {
  if (!yaml.test(file.path) || file.path.startsWith('.github/workflows/')) return false;
  const compose = composePath.test(file.path);
  const recognized = compose || /^(?:\uFEFF)?(?:apiVersion|'apiVersion'|"apiVersion")[ \t]*:/m.test(file.text);
  if (!recognized) return false;
  let inspected = compose;
  for (const {entries, unsupported} of blockDocuments(file.text, {inlineCollections:compose})) {
    const pod = compose ? null : podPath(entries);
    if (!compose && !pod) continue;
    inspected = true;
    for (const entry of entries) {
      const path = entry.path;
      const composeService = compose && path.length === 3 && path[0] === 'services' && typeof path[1] === 'string';
      const kubernetesContainer = pod && path.length === pod.length + 4 && pod.every((part,index) => path[index] === part) &&
        containerFields.has(path[pod.length]) && Number.isInteger(path[pod.length+1]) && path.at(-2) === 'securityContext';
      if (composeService && path.at(-1) === 'image' && !unsupported)
        inspectMutableImage(entry.value, emit, 'COMPOSE_MUTABLE_IMAGE', entry.line, path.join('.'));
      if ((!composeService && !kubernetesContainer) || path.at(-1) !== 'privileged') continue;
      const explicit = /^(?:true|True|TRUE)$/.test(entry.raw);
      const knownFalse = /^(?:false|False|FALSE)$/.test(entry.raw);
      if (knownFalse) continue;
      const ruleId = compose ? 'COMPOSE_PRIVILEGED_SERVICE' : 'KUBERNETES_PRIVILEGED_CONTAINER';
      const description = compose ? 'A Compose service explicitly requests privileged mode.' : 'A Kubernetes container explicitly requests privileged mode.';
      const verification = decide(function* () {
        yield { action: 'Read the container privilege setting in its declared scope', lineNumber: entry.line };
        return explicit && !unsupported ? ['VERIFIED', description] :
          ['NEEDS_REVIEW', 'The container privilege setting could not be resolved from the supported YAML syntax.'];
      }());
      const setting = path.join('.');
      emit([ruleId, setting], {findingType: 'CONFIGURATION', ruleId, severity: 'HIGH', lineNumber: entry.line, setting,
        description: explicit ? description : 'A container privilege setting needs review.',
        richSolution: 'Remove privileged mode where possible and grant only the specific permissions the workload needs.'}, verification);
    }
    if (unsupported) gap('This manifest uses YAML constructs outside the supported block mapping checks.');
  }
  return inspected;
}
