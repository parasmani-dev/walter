const el = id => document.getElementById(id);
const panels = ['setup', 'progress', 'results', 'error-panel'];
let lastResult;

function show(panel) {
  panels.forEach(id => { el(id).hidden = id !== panel; });
  window.scrollTo(0, 0);
}

function node(tag, text, cls) {
  const element = document.createElement(tag);
  element.textContent = text;
  if (cls) element.className = cls;
  return element;
}
function evidence(decision) {
  const block = node('div', '', 'evidence-block');
  const verdict = node('span', label(decision.verdict), 'pill');
  verdict.dataset.tone = {VERIFIED:'passed', NEEDS_REVIEW:'incomplete', DISMISSED:'unknown'}[decision.verdict];
  block.append(verdict, node('p', decision.reason));
  const steps = node('ol', '');
  for (const step of decision.trace) {
    const details = [step.action];
    if (step.filePath) details.push(step.filePath);
    if (step.lineNumber) details.push('line ' + step.lineNumber);
    if (step.argument) details.push('argument ' + step.argument);
    if (step.source) details.push(step.source);
    steps.append(node('li', details.join(' · ')));
  }
  block.append(steps);
  return block;
}

const draftDialog = el('draft-dialog');
const draftToken = el('draft-token');
let pendingDraft;
draftDialog.addEventListener('close', () => {
  draftToken.value = '';
  pendingDraft = undefined;
});
el('draft-cancel').addEventListener('click', () => draftDialog.close());
el('draft-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (!pendingDraft) return;
  const { button, status, jobId, findingId } = pendingDraft;
  draftToken.value = draftToken.value.trim();
  if (!draftToken.reportValidity()) return;
  const body = JSON.stringify({ findingId, githubToken: draftToken.value });
  draftToken.value = '';
  draftDialog.close();
  button.disabled = true;
  status.textContent = 'Opening draft…';
  try {
    const draft = await request('/scan/' + jobId + '/draft-pr', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body
    });
    const link = node('a', 'View draft PR #' + draft.number);
    link.href = draft.url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    status.replaceChildren(link);
  } catch (error) {
    status.textContent = error.message;
    button.disabled = false;
  }
});

function draftControl(job, finding, edit) {
  const controls = node('div', '');
  const button = node('button', 'Open draft PR');
  button.type = 'button';
  const status = node('p', '');
  status.setAttribute('role', 'status');
  button.addEventListener('click', () => {
    pendingDraft = { button, status, jobId: job.id, findingId: finding.id };
    el('draft-change').textContent = edit + ' · ' + job.repositoryUrl;
    draftToken.value = '';
    draftDialog.showModal();
  });
  controls.append(node('p', 'Proposed edit · ' + edit), button, status);
  return controls;
}

function upgradeControl(job, finding, initial) {
  const controls = node('div', '');
  const button = node('button', 'Test dependency upgrade');
  button.type = 'button';
  const status = node('p', '');
  status.setAttribute('role', 'status');
  controls.append(button, status);
  function showUpgrade(upgrade) {
    if (upgrade.status === 'PASSED') {
      const changes = node('details', '', 'finding');
      changes.append(node('summary', 'Review tested lockfile and manifest edits'));
      for (const change of upgrade.changes) {
        changes.append(node('p', change.file + ' · ' + change.location),
          node('pre', 'Before\n' + change.before + '\n\nAfter\n' + change.after));
      }
      controls.replaceChildren(node('p', upgrade.tests + ' ' + upgrade.advisory), changes, draftControl(job, finding, upgrade.summary));
      return;
    }
    button.disabled = upgrade.status === 'VALIDATING';
    status.textContent = upgrade.status === 'VALIDATING' ? 'Testing the exact upgrade…' : upgrade.reason ?? '';
  }
  const path = '/scan/' + job.id;
  async function waitForUpgrade(upgrade) {
    showUpgrade(upgrade);
    for (let i = 0; upgrade.status === 'VALIDATING' && i < 160; i++) {
      await new Promise(resolve => setTimeout(resolve, 1000));
      if (!controls.isConnected) return;
      upgrade = (await request(path)).upgrades[finding.id];
    }
    if (upgrade.status === 'VALIDATING') throw new Error('Validation is still running. Check again to see the result.');
    showUpgrade(upgrade);
  }
  function showError(error) { status.textContent = error.message; button.disabled = false; }
  button.addEventListener('click', async () => {
    showUpgrade({status:'VALIDATING'});
    try {
      const upgrade = await request(path + '/prepare-upgrade', {method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({findingId:finding.id})});
      await waitForUpgrade(upgrade);
    } catch (error) { showError(error); }
  });
  if (initial.status === 'VALIDATING') void waitForUpgrade(initial).catch(showError);
  else showUpgrade(initial);
  return controls;
}

const number = value => value.toLocaleString();
const label = value => value.replaceAll('_', ' ').toLowerCase().replace(/^./, first => first.toUpperCase());
const locationText = finding => finding.filePath + (finding.lineNumber ? ':' + finding.lineNumber : '');
const safeTreeName = name => name.replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g, '�');
const seconds = ms => (ms / 1000).toFixed(1) + ' s';

function stageDetail(stage) {
  if (stage.state === 'skipped') return stage.skipReason;
  const m = stage.metrics;
  if (!m) return stage.description;
  const pair = (count, word) => number(count) + ' ' + word;
  switch (stage.id) {
    case 'source': return pair(m.files, 'files') + ' · ' + pair(m.textFiles, 'text files');
    case 'analysis': return pair(m.findings, 'local findings') + ' · ' + pair(m.lockedVersions, 'locked versions');
    case 'advisories': {
      const checked = number(m.checkedVersions) + ' / ' + pair(m.selectedVersions, 'selected versions checked');
      const outcome = m.phase === 'details' ? 'Reading advisory details' : m.outcome ? label(m.outcome) : '';
      return [checked, outcome].filter(Boolean).join(' · ');
    }
    case 'history': return pair(m.commits, 'commits read') + ' · ' + label(m.outcome);
    case 'report': return pair(m.findings, 'active findings') + ' · ' + pair(m.coverageGaps, 'coverage gaps');
    default: return m.outcome ? label(m.outcome) : stage.description;
  }
}

function renderProgress(job) {
  const stages = job.pipeline?.stages ?? [];
  const enabled = stages.filter(stage => stage.state !== 'skipped');
  const complete = enabled.filter(stage => stage.state === 'complete').length;
  const current = enabled.find(stage => stage.state === 'running');
  const bar = el('scan-bar');
  const details = el('scan-detail');
  const headline = current?.title ?? (job.status === 'COMPLETED' ? 'Report ready' : job.progress);
  if (el('activity').textContent !== headline) el('activity').textContent = headline;
  const detail = current ? stageDetail(current) : job.status === 'PENDING' ? 'Waiting for the analysis worker.' : '';
  if (details.textContent !== detail) details.textContent = detail;
  if (enabled.length) {
    bar.setAttribute('aria-valuemax', String(enabled.length));
    bar.setAttribute('aria-valuenow', String(complete));
    bar.setAttribute('aria-valuetext', complete + ' of ' + enabled.length + ' stages complete');
  } else {
    bar.removeAttribute('aria-valuemax');
    bar.removeAttribute('aria-valuenow');
    bar.removeAttribute('aria-valuetext');
  }
  el('scan-stage-count').textContent = enabled.length ? complete + ' of ' + enabled.length + ' stages complete' : '';
  const states = {complete:'Complete', running:'In progress', skipped:'Skipped', pending:'Waiting', failed:'Stopped'};
  const marks = {complete:'✓', running:'', skipped:'–', pending:'', failed:'!'};
  const segments = enabled.map(stage => stage.id + ':' + stage.state).join(',');
  if (bar.dataset.stages !== segments) {
    bar.dataset.stages = segments;
    bar.replaceChildren(...enabled.map(stage => {
      const segment = node('span', '', 'scan-segment');
      segment.dataset.state = stage.state;
      return segment;
    }));
  }
  const list = el('scan-stages');
  const stageSnapshot = JSON.stringify(stages);
  if (list.dataset.snapshot === stageSnapshot) return;
  list.dataset.snapshot = stageSnapshot;
  list.replaceChildren(...stages.map(stage => {
    const item = node('li', '', 'scan-stage');
    const mark = node('span', marks[stage.state], 'scan-stage-mark');
    mark.setAttribute('aria-hidden', 'true');
    item.dataset.state = stage.state;
    if (stage.state === 'running') item.setAttribute('aria-current', 'step');
    const body = node('span', '', 'scan-stage-body');
    body.append(node('strong', stage.title), node('span', stageDetail(stage), 'meta'));
    const info = states[stage.state] + (stage.durationMs === undefined ? '' : ' · ' + seconds(stage.durationMs));
    item.append(mark, body, node('span', info, 'scan-stage-status'));
    return item;
  }));
}

function renderTimings(pipeline) {
  el('scan-performance').hidden = !pipeline;
  if (!pipeline) return;
  el('scan-totals').textContent = seconds(pipeline.elapsedMs) + ' scan time · ' + seconds(pipeline.queueMs) + ' in queue';
  el('scan-timings').replaceChildren(...pipeline.stages.filter(stage => stage.durationMs !== undefined).map(stage => {
    const row = node('li', '');
    row.append(node('span', stage.title), node('strong', stage.durationMs < 1000 ? number(stage.durationMs) + ' ms' : seconds(stage.durationMs)));
    return row;
  }));
}

function renderSummary(report, pipeline) {
  const { scanMetadata: meta, findingsSummary: counts, summary, gate } = report;
  const repo = meta.repositoryUrl.replace(/^https:\/\/github\.com\//, '');
  el('repository-title').textContent = repo === '.' ? 'Local repository' : repo;
  el('repository-info').textContent = [(meta.commitSha ?? meta.snapshotId).slice(0, 12),
    label(meta.mode) + ' scan', number(meta.textFiles) + ' text files scanned',
    pipeline || meta.durationMs !== undefined ? seconds(pipeline?.elapsedMs ?? meta.durationMs) : null,
    new Date(meta.timestamp).toLocaleString()].filter(Boolean).join(' · ');
  const status = el('gate-status');
  status.textContent = label(gate.status);
  status.dataset.tone = gate.status.toLowerCase();
  el('gate-summary').textContent = number(gate.blockers.length) + ' blocking findings';
  el('gate-reason').textContent = gate.reason;
  const tests = gate.testOnly;
  el('test-gate-summary').textContent = number(tests.findings.length) + ' test-only findings · ' +
    number(tests.coverageGaps) + ' test coverage gaps';

  el('affected-files').textContent = number(counts.totalFindings) + ' across ' + number(summary.affectedFiles) + ' locations';
  el('severity-bar').replaceChildren();
  el('severity-counts').replaceChildren();
  for (const [severity, count] of Object.entries(summary.severity)) {
    const tone = severity.toLowerCase();
    if (count) {
      const segment = node('span', '', 'severity-segment');
      segment.dataset.tone = tone;
      segment.style.flexGrow = count;
      el('severity-bar').append(segment);
    }
    const item = node('span', '', 'severity-key');
    item.dataset.tone = tone;
    item.append(node('strong', number(count)), node('span', label(severity)));
    el('severity-counts').append(item);
  }
  el('overview').replaceChildren();
  const metrics = [
    [meta.partial ? 'Partial score' : 'Security score', report.securityScore + ' / 100', 'Grade ' + report.letterGrade],
    ['New or returning', number(counts.newRegressions + counts.regressions), counts.newRegressions + ' new · ' + counts.regressions + ' reintroduced'],
    ['Persistent', number(counts.persistentFindings), counts.resolvedRegressions + ' resolved'],
    ['Coverage gaps', number(summary.coverageGaps), summary.needsReview + ' candidates need review'],
    ['Locked versions checked', report.advisories ? number(report.advisories.checkedVersions) : 'Off',
      report.advisories ? number(report.advisories.matches) + ' advisory matches · ' + label(report.advisoryStatus) :
        number(report.lockedDependencies?.components.length ?? 0) + ' locked versions']
  ];
  for (const [title, value, detail] of metrics) {
    const card = node('div', '', 'metric');
    card.append(node('span', title), node('strong', value), node('span', detail, 'meta'));
    el('overview').append(card);
  }
}

function findingBrowser(job, report) {
  const list = el('findings'), search = el('findings-search'), filter = el('findings-filter'), more = el('more-findings');
  const blockers = new Set(report.gate.blockers.map(finding => finding.id));
  const fixable = new Set(job.fixableFindingIds);
  const severity = Object.keys(report.summary.severity);
  const rows = [...report.findings].sort((a,b) => Number(blockers.has(b.finding.id)) - Number(blockers.has(a.finding.id)) ||
    severity.indexOf(a.finding.severity) - severity.indexOf(b.finding.severity));
  let selectedFile = '', priority = null, matches = [], shown = 0;
  function findingRow({ finding: f, classification, previousPath }) {
    const row = node('details', '', 'finding');
    row.id = 'finding-' + f.id;
    const heading = node('summary', '', 'finding-heading');
    const severity = node('span', label(f.severity), 'pill');
    severity.dataset.tone = f.severity.toLowerCase();
    const title = node('span', '', 'finding-label');
    title.append(node('span', f.description), node('span', locationText(f), 'file-location'));
    heading.append(severity, title);
    const detail = node('div', '', 'finding-detail');
    detail.append(node('p', [label(classification), blockers.has(f.id) ? 'Gate blocker' : null,
      f.scope === 'test-only' ? 'Test-only' : null].filter(Boolean).join(' · '), 'meta'));
    if (previousPath) detail.append(node('p', 'Previously in ' + previousPath, 'meta'));
    if (f.setting) detail.append(node('p', 'Setting · ' + f.setting, 'meta'));
    if (f.targetPath) detail.append(node('p', (f.findingType === 'MISSING_LOCAL_IMPORT' ? 'Expected import target · ' : 'Policy target · ') + f.targetPath, 'meta'));
    if (f.source) detail.append(node('p', f.source + ' → ' + f.sink));
    if (f.verification) detail.append(evidence(f.verification));
    detail.append(node('p', f.richSolution));
    if (f.advisoryId) {
      const link = node('a', 'Open advisory ' + f.advisoryId);
      link.href = 'https://osv.dev/vulnerability/' + encodeURIComponent(f.advisoryId);
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      detail.append(link);
      if (f.fixedVersions?.length) detail.append(node('p', 'Published fixed boundaries · ' + f.fixedVersions.join(', '), 'meta'));
    }
    if (job.upgrades?.[f.id]) detail.append(upgradeControl(job, f, job.upgrades[f.id]));
    else if (fixable.has(f.id) && classification !== 'RESOLVED') detail.append(draftControl(job, f, job.fixPreviews[f.id]));
    row.append(heading, detail);
    return row;
  }
  function showMore() {
    const page = matches.slice(shown, shown + 15);
    list.append(...page.map(findingRow));
    shown += page.length;
    el('findings-count').textContent = matches.length ? number(shown) + ' of ' + number(matches.length) + ' shown' : '0 matches';
    more.hidden = shown >= matches.length;
    more.textContent = 'Show ' + Math.min(15, matches.length - shown) + ' more';
  }
  function refresh() {
    const query = search.value.trim().toLowerCase();
    matches = rows.filter(({finding: f, classification}) => {
      const active = classification !== 'RESOLVED';
      const view = filter.value;
      const applies = view === 'all' || (view === 'resolved' ? !active : active &&
        (view === 'active' || (view === 'blockers' && blockers.has(f.id)) || (view === 'tests' && f.scope === 'test-only')));
      return applies && (!selectedFile || selectedFile === f.filePath) && (!query ||
        (priority ? f.scope !== 'test-only' && (priority.dependency ? f.packageName + ' ' + f.packageVersion : f.description) === priority.label :
          [f.description, f.filePath, f.ruleId, f.advisoryId, f.setting].join(' ').toLowerCase().includes(query)));
    });
    list.replaceChildren();
    if (!matches.length) list.append(node('p', report.findings.length ? 'No findings match this view.' : 'No verified findings in this scan.', 'empty-state'));
    el('file-filter').hidden = !selectedFile;
    el('selected-file').textContent = selectedFile;
    shown = 0;
    showMore();
  }
  function selectFile(path) {
    selectedFile = path;
    if (path) {
      filter.value = 'active';
      priority = null;
      search.value = '';
    }
    for (const button of el('tree').querySelectorAll('button[data-path]'))
      button.setAttribute('aria-pressed', String(button.dataset.path === path));
    refresh();
  }
  search.value = '';
  filter.value = 'active';
  search.oninput = () => { priority = null; refresh(); };
  filter.onchange = refresh;
  more.onclick = showMore;
  el('clear-file').onclick = () => {
    selectFile('');
    search.focus();
  };
  const { priorities, priorityGroups } = report.summary;
  el('priorities').hidden = !priorities.length;
  el('priority-count').textContent = priorityGroups > priorities.length ? priorities.length + ' of ' + priorityGroups + ' groups' : '';
  el('priority-list').replaceChildren(...priorities.map(group => {
    const item = node('button', '', 'priority-row');
    item.type = 'button';
    const text = node('span', '', 'priority-text');
    text.append(node('strong', group.label), node('span', group.filePath + (group.lineNumber ? ':' + group.lineNumber : ''), 'file-location'));
    const unit = group.dependency ? (group.count === 1 ? 'advisory' : 'advisories') : (group.count === 1 ? 'finding' : 'findings');
    item.append(text, node('span', number(group.count) + ' ' + unit, 'priority-count'));
    item.onclick = () => {
      filter.value = 'active';
      priority = group;
      search.value = group.label;
      selectFile('');
      el('findings-title').focus();
    };
    return item;
  }));
  refresh();
  return (path, findingId) => {
    selectFile(!findingId && selectedFile === path ? '' : path);
    if (findingId) {
      const index = matches.findIndex(({finding}) => finding.id === findingId);
      if (index < 0) return;
      while (shown <= index) showMore();
      const row = el('finding-' + findingId);
      row.open = true;
      row.querySelector('summary').focus();
      return;
    }
    if (selectedFile && window.matchMedia('(max-width: 735px)').matches) el('findings-title').focus();
  };
}

function renderTree(tree, findings, onSelect) {
  const container = el('tree');
  const directories = new Map([['', []]]);
  const activeAt = new Map();
  for (const {finding, classification} of findings) {
    if (classification === 'RESOLVED') continue;
    for (let path = finding.filePath; path; path = path.slice(0, Math.max(0,path.lastIndexOf('/'))))
      activeAt.set(path, (activeAt.get(path) ?? 0) + 1);
  }
  let folderCount = 0;
  for (const item of tree) {
    const parent = item.path.slice(0, Math.max(0,item.path.lastIndexOf('/')));
    directories.get(parent).push(item);
    if (item.type === 'folder') {
      directories.set(item.path, []);
      folderCount++;
    }
  }
  el('tree-summary').textContent = number(tree.length - folderCount) + ' files · ' + number(folderCount) + ' folders';
  function branch(path) {
    const list = node('ul', '', 'tree-list');
    const children = directories.get(path).sort((a, b) => Number(b.type === 'folder') - Number(a.type === 'folder'));
    for (const item of children) {
      const entry = node('li', '', 'tree-entry');
      const folder = item.type === 'folder';
      const row = node(folder ? 'summary' : 'button', '', 'tree-row');
      const icon = node('span', '', folder ? 'folder-icon' : 'file-icon');
      icon.setAttribute('aria-hidden', 'true');
      row.append(icon, node('span', safeTreeName(item.name), 'tree-name'));
      const count = activeAt.get(item.path);
      if (count) {
        const badge = node('span', number(count), 'tree-count');
        badge.setAttribute('aria-label', count + ' active findings');
        row.append(badge);
      }
      row.title = safeTreeName(item.path);
      if (folder) {
        const details = node('details', '', 'tree-folder');
        details.append(row);
        details.addEventListener('toggle', () => {
          if (details.open && details.childElementCount === 1) details.append(branch(item.path));
        });
        entry.append(details);
      } else {
        row.type = 'button';
        row.dataset.path = item.path;
        row.setAttribute('aria-pressed', 'false');
        row.onclick = () => onSelect(item.path);
        entry.append(row);
      }
      list.append(entry);
    }
    return list;
  }
  container.replaceChildren(tree.length ? branch('') : node('p', 'No files in this snapshot.', 'empty-state'));
  container.scrollTop = 0;
}

function render(job) {
  lastResult = job.result;
  const report = lastResult.jsonReport, meta = report.scanMetadata;
  renderSummary(report, job.pipeline);
  renderTimings(job.pipeline);
  const selectFile = findingBrowser(job, report);
  renderTree(job.fileTree, report.findings, selectFile);
  const history = report.gitHistory;
  el('git-history-panel').hidden = !history;
  if (history) {
    el('git-history-status').textContent = history.status.toLowerCase() + ' · ' + history.commits.length +
      ' of up to ' + history.requestedCommits + ' commits read' + (history.startCommit ? ' from ' + history.startCommit : '');
    const list = el('git-history-findings');
    list.replaceChildren();
    for (const finding of history.findings) {
      const details = node('details', '', 'finding');
      const locations = node('ul');
      for (const location of finding.locations) locations.append(node('li',
        [location.commitSha, location.filePath, 'line ' + location.lineNumber, location.verdict.toLowerCase().replaceAll('_', ' ')].join(' · ')));
      details.append(node('summary', finding.patternType.replaceAll('_', ' ') + ' · ' + finding.maskedSecret), locations);
      list.append(details);
    }
    if (!history.findings.length) list.append(node('p', 'No credential findings in the scanned patches.'));
    for (const gap of history.gaps) list.append(node('p', [gap.commitSha, gap.reason].filter(Boolean).join(' · '), 'meta'));
  }
  for (const [section, verdict] of [['review', 'NEEDS_REVIEW'], ['dismissed', 'DISMISSED']]) {
    const container = el(section);
    container.replaceChildren();
    for (const candidate of report.candidateDecisions.filter(c => c.verdict === verdict)) {
      const row = node('details', '', 'finding');
      row.append(node('summary', [candidate.findingType, candidate.filePath, candidate.lineNumber].filter(Boolean).join(' · ')),
        evidence(candidate));
      if (candidate.relatedFinding) {
        const finding = candidate.relatedFinding;
        const link = node('a', 'View verified finding at ' + locationText(finding));
        link.href = '#finding-' + finding.id;
        link.onclick = event => {
          event.preventDefault();
          selectFile(finding.filePath, finding.id);
        };
        row.append(link);
      }
      container.append(row);
    }
    el(section + '-panel').hidden = !container.childElementCount;
  }
  el('review-count').textContent = number(report.summary.needsReview);
  el('coverage-summary').textContent = meta.ruleVersion + ' · ' + (meta.partial ? 'Partial coverage' : 'Enabled checks completed');
  const branch = el('branch-protection');
  branch.hidden = !report.branchProtection;
  if (report.branchProtection) branch.textContent = 'Default branch protection · ' + report.branchProtection.status.toLowerCase();
  const coverage = el('coverage');
  coverage.replaceChildren();
  for (const file of report.coverage) {
    if (file.completed.length) coverage.append(node('li', file.filePath + ' · ' + file.completed.join(', ')));
    for (const gap of file.gaps) coverage.append(node('li', file.filePath + ' · ' + gap.rule + ' · ' + gap.reasons.join(' ')));
  }
  for (const prior of report.deferredHistory)
    coverage.append(node('li', 'History comparison deferred · ' + prior.filePath + ' · ' + prior.reason));
  el('inventory').replaceChildren(...report.dependencies.map(d => node('li', d.packageName + ' ' + d.packageVersion + ' · ' + d.group + ' · ' + d.filePath)));
  if (!report.dependencies.length) el('inventory').append(node('li', 'No declared packages found.'));
  const locked = report.lockedDependencies;
  el('locked-inventory').textContent = 'Locked components · ' + locked.components.length +
    ' · ' + locked.status.toLowerCase().replaceAll('_', ' ');
  const lockedIssues = el('locked-issues');
  lockedIssues.replaceChildren(...locked.issues.map(({filePath, reasons}) => node('li', filePath + ' · ' + reasons.join(' '))));
  lockedIssues.hidden = !locked.issues.length;
  el('advisory-status').textContent = report.advisories ?
    'Advisory coverage · ' + report.advisoryStatus.toLowerCase().replaceAll('_', ' ') + ' · ' +
      report.advisories.checkedVersions + '/' + report.advisories.selectedVersions + ' selected locked versions checked.' :
    'Advisory lookup is off.';
  if (report.advisories?.distinctAdvisories) el('advisory-status').textContent +=
    ' Details loaded for ' + report.advisories.detailsRead + '/' + report.advisories.distinctAdvisories + ' advisories.';
  el('trend').replaceChildren(...report.trend.map(t => node('li', new Date(t.timestamp).toLocaleString() + ' · ' + t.securityScore + '/100')));
  const sarif = el('save-sarif');
  sarif.hidden = meta.partial;
  sarif.href = '/scan/' + job.id + '/sarif';
  el('save-sbom').href = '/scan/' + job.id + '/sbom';
  show('results');
  el('results').querySelector('h1').focus();
}

async function request(path, options) {
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Request failed.');
  return data;
}

async function refreshWatch() {
  const panel = el('watch-panel');
  const status = el('watch-status');
  try {
    const watch = await request('/watch');
    if (!watch.enabled) { panel.hidden = true; return; }
    panel.hidden = false;
    const repo = watch.repositoryUrl.slice('https://github.com/'.length);
    const latest = watch.job;
    const detail = watch.status === 'UNAVAILABLE' ? 'Automatic check unavailable. Walter will retry.' :
      latest ? 'Last automatic scan ' + latest.commit.slice(0,7) + ' · ' + (latest.gate ?? latest.status).toLowerCase() :
        watch.status === 'CURRENT' ? 'Saved scan is current at ' + watch.commit.slice(0,7) : 'Waiting for the next check.';
    status.textContent = 'Watching ' + repo + ' on main · ' + detail;
    const open = el('watch-report');
    open.hidden = latest?.status !== 'COMPLETED';
    open.onclick = async () => {
      try { render(await request('/scan/' + latest.id)); }
      catch (error) { status.textContent = error.message; }
    };
  } catch { status.textContent = 'Automatic scan status is temporarily unavailable.'; }
  setTimeout(refreshWatch, 15_000);
}

void refreshWatch();
el('mode').addEventListener('change', () => { el('history-option').hidden = el('mode').value === 'dependencies'; });
el('scan-form').addEventListener('submit', async event => {
  event.preventDefault();
  const input = { repositoryUrl: el('repository').value.trim(), mode: el('mode').value };
  const checkHistory = el('scan-git-history');
  if (input.mode !== 'dependencies' && checkHistory.checked) input.historyDepth = 10;
  checkHistory.checked = false;
  el('scan-repository').textContent = input.repositoryUrl.replace(/^https:\/\/github\.com\//i, '') + ' · ' + label(input.mode) + ' scan';
  renderProgress({ status:'PENDING', progress:'Queuing scan…' });
  const started = performance.now();
  const tick = () => { el('scan-elapsed').textContent = seconds(performance.now() - started); };
  tick();
  const clock = setInterval(tick, 125);
  show('progress');
  el('scan-title').focus();
  try {
    const { jobId } = await request('/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(input) });
    for (;;) {
      const job = await request('/scan/' + jobId);
      if (job.status === 'FAILED') throw new Error(job.error);
      renderProgress(job);
      if (job.status === 'COMPLETED') { render(job); break; }
      await new Promise(resolve => setTimeout(resolve, 250));
    }
  } catch (error) { el('problem').textContent = error.message; show('error-panel'); }
  finally { clearInterval(clock); }
});
document.querySelectorAll('.again').forEach(button => button.addEventListener('click', () => { show('setup'); el('repository').focus(); }));
el('print').addEventListener('click', () => window.print());
function download(content, type, filename) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
el('save-json').addEventListener('click', () => download(JSON.stringify(lastResult.jsonReport, null, 2), 'application/json', 'walter-report.json'));
el('save-md').addEventListener('click', () => download(lastResult.summaryMarkdown, 'text/markdown', 'walter-report.md'));
el('save-detailed').addEventListener('click', () => download(lastResult.markdownReport, 'text/markdown', 'walter-report-full.md'));
