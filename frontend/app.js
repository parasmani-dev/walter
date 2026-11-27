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
  const block = node('div', '');
  block.append(node('p', decision.verdict.replaceAll('_', ' ') + ' · ' + decision.reason));
  const steps = node('ol', '');
  for (const step of decision.trace) {
    const details = [step.action];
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

function render(job) {
  lastResult = job.result;
  const report = lastResult.jsonReport, meta = report.scanMetadata, counts = report.findingsSummary;
  el('repository-info').textContent = [meta.repositoryUrl, (meta.commitSha ?? meta.snapshotId).slice(0, 12),
    meta.mode + ' scan', meta.textFiles + ' text files', new Date(meta.timestamp).toLocaleString()].join(' · ');
  el('overview').replaceChildren();
  for (const [label, value] of [[meta.partial ? 'Partial score' : 'Score', report.securityScore + ' / ' + report.letterGrade], ['New', counts.newRegressions],
    ['Persistent', counts.persistentFindings], ['Reintroduced', counts.regressions], ['Resolved', counts.resolvedRegressions]]) {
    const card = node('div', '', 'metric');
    card.append(node('strong', value), node('span', label));
    el('overview').append(card);
  }
  const findings = el('findings');
  findings.replaceChildren();
  const fixable = new Set(job.fixableFindingIds);
  for (const { finding: f, classification, previousPath } of report.findings) {
    const row = node('details', '', 'finding');
    row.append(node('summary', f.description), node('p', [classification, f.severity, f.filePath + (f.lineNumber ? ':' + f.lineNumber : '')].join(' · '), 'meta'));
    if (previousPath) row.append(node('p', 'Previously in ' + previousPath, 'meta'));
    if (f.setting) row.append(node('p', 'Setting · ' + f.setting, 'meta'));
    if (f.targetPath) row.append(node('p', (f.findingType === 'MISSING_LOCAL_IMPORT' ? 'Expected import target · ' : 'Policy target · ') + f.targetPath, 'meta'));
    if (f.source) row.append(node('p', f.source + ' → ' + f.sink));
    if (f.verification) row.append(evidence(f.verification));
    row.append(node('p', f.richSolution));
    if (f.advisoryId) {
      const link = node('a', 'Open advisory ' + f.advisoryId);
      link.href = 'https://osv.dev/vulnerability/' + encodeURIComponent(f.advisoryId);
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      row.append(link);
      if (f.fixedVersions?.length) row.append(node('p', 'Published fixed boundaries · ' + f.fixedVersions.join(', '), 'meta'));
    }
    if (job.upgrades?.[f.id]) row.append(upgradeControl(job, f, job.upgrades[f.id]));
    else if (fixable.has(f.id) && classification !== 'RESOLVED') row.append(draftControl(job, f, job.fixPreviews[f.id]));
    findings.append(row);
  }
  if (!report.findings.length) findings.append(node('p', 'No verified findings in this report.'));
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
      container.append(row);
    }
    el(section + '-panel').hidden = !container.childElementCount;
  }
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
  el('tree').textContent = job.fileTree.map(f => '  '.repeat(f.depth) + f.name + (f.type === 'folder' ? '/' : '')).join('\n') || 'Empty repository';
  el('validation').textContent = report.validationVerdicts[0].message;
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
  el('activity').textContent = 'Queuing scan…';
  show('progress');
  try {
    const { jobId } = await request('/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(input) });
    for (;;) {
      const job = await request('/scan/' + jobId);
      if (job.status === 'FAILED') throw new Error(job.error);
      if (job.status === 'COMPLETED') { render(job); break; }
      el('activity').textContent = job.progress;
      await new Promise(resolve => setTimeout(resolve, 400));
    }
  } catch (error) { el('problem').textContent = error.message; show('error-panel'); }
});
document.querySelectorAll('.again').forEach(button => button.addEventListener('click', () => { show('setup'); el('repository').focus(); }));
el('print').addEventListener('click', () => window.print());
function download(content, type, ext) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'walter-report.' + ext;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
el('save-json').addEventListener('click', () => download(JSON.stringify(lastResult.jsonReport, null, 2), 'application/json', 'json'));
el('save-md').addEventListener('click', () => download(lastResult.markdownReport, 'text/markdown', 'md'));
