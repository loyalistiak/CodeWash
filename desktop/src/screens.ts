// F178: CodeWash screens render verified native projections; there are no sample run records.
import type { Candidate, Gate, Plan, RecordRef, RunView } from './bridge';
import type { Snapshot } from './state';

export type Screen = 'wash' | 'runs' | 'setup' | 'settings' | 'monitor' | 'plan' |
  'review' | 'export' | 'detail' | 'verify' | 'recovery' | 'policies';
export type Draft = {
  source: string; policy: string; include: string; exclude: string; refactor: string;
  targets: string; contexts: string; destination: string; verifyPath: string;
  setupProfile: string; setupBundle: string; predecessor: string;
  policyName: string; policyBase: string; policyModel: string;
  markerAction: string; metadataAction: string;
};
export type ViewContext = {
  screen: Screen; state: Snapshot; draft: Draft; proposalIndex: number;
  preservedProposalIds: ReadonlySet<string>;
  historyQuery: string; historyFilter: 'all' | 'active' | 'terminal';
};
export const blankDraft: Draft = {
  source: '', policy: 'approved-cleanup', include: '', exclude: '', refactor: '',
  targets: '', contexts: '', destination: '', verifyPath: '',
  setupProfile: '', setupBundle: '', predecessor: '', policyName: '',
  policyBase: 'approved-cleanup', policyModel: 'none', markerAction: 'REMOVE', metadataAction: 'REMOVE',
};

export function landing(state: Snapshot): Screen {
  if (state.selected && state.selected.stage !== 'TERMINAL') return 'monitor';
  if (!state.readiness || state.readiness.qualification === 'NOT_INSTALLED') return 'setup';
  return 'wash';
}

const glyphs: Record<string, string> = {
  wash: '<path d="m7 4-4 4 4 4m10-8 4 4-4 4M3 17c5 3 11 2 17-3M8 21c4 0 8-1 11-3"/>',
  runs: '<path d="M4 9a8 8 0 1 1 .5 7M3 4v5h5M12 7v5l3.5 2"/>',
  policies: '<path d="M12 3 20 6v5c0 4.4-3.2 8-8 10-4.8-2-8-5.6-8-10V6l8-3Z M8 9h8M8 12h6M8 15h4"/>',
  setup: '<path d="M8 3v5m8-5v5M5 8h14v4a7 7 0 0 1-7 7h0a7 7 0 0 1-7-7V8Zm7 11v3M9 12h6"/>',
  settings: '<path d="m10 2-.6 3-2 .9-2.6-1.1-2 3.4 2 1.9v3.8l-2 1.9 2 3.4 2.6-1.1 2 .9.6 3h4l.6-3 2-.9 2.6 1.1 2-3.4-2-1.9v-3.8l2-1.9-2-3.4-2.6 1.1-2-.9-.6-3Z"/><circle cx="12" cy="12" r="3.1"/>',
};
// Preserve the approved outline icon vocabulary; a native screen adds no stock glyphs.
const icon = (name: string) => `<svg class="cw-icon" viewBox="0 0 24 24" aria-hidden="true">${glyphs[name]}</svg>`;
export const escape = (value: unknown): string => String(value ?? '').replace(/[&<>"']/g,
  char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]!);
const button = (label: string, action: string, style = '', disabled = false) =>
  `<button type="button" class="cw-button ${style}" data-action="${action}" ${disabled ? 'disabled' : ''}>${label}</button>`;
const header = (eyebrow: string, title: string, subtitle: string) =>
  `<div class="cw-heading"><div><span class="cw-eyebrow">${eyebrow}</span><h1 tabindex="-1">${title}</h1><p>${subtitle}</p></div></div>`;
const rows = (items: [string, unknown][]) => `<dl class="cw-summary">${items.map(([key, value]) =>
  `<div><dt>${escape(key)}</dt><dd>${escape(value)}</dd></div>`).join('')}</dl>`;
const limitations = (items: string[]) => items.length
  ? `<section class="cw-panel cw-section-gap"><h2>Limitations</h2><ul>${items.map(item => `<li>${escape(item)}</li>`).join('')}</ul></section>` : '';
const selected = (s: Snapshot) => s.selected;
const has = (run: RunView | null, gate: Gate) => !!run?.owner_online && !run.pending_decision && !!run.binding && run.allowed_gates.includes(gate);
const sameRef = (a: RecordRef | null, b: RecordRef | null): boolean =>
  a === null || b === null ? a === b : a.record_id === b.record_id && a.record_hash === b.record_hash;

// Run, plan and candidate reads may span an owner transition. Only evidence
// matching the displayed live binding can open a decision confirmation.
export function canDecide(s: Snapshot, gate: Gate): boolean {
  const run = s.selected; const binding = run?.binding;
  if (!run || !binding || !has(run, gate) || run.quarantined || s.busy || s.loading || s.reconciliationNeeded ||
    binding.run_id !== run.run_id || binding.stage !== run.stage ||
    !sameRef(binding.policy_ref, run.policy_ref) || binding.artifact_hash !== run.active_artifact ||
    binding.checkpoint?.sequence !== run.checkpoint?.sequence ||
    binding.checkpoint?.event_hash !== run.checkpoint?.event_hash) return false;
  const matchesPlan = (plan: Plan | null): plan is Plan => !!plan && plan.run_id === run.run_id &&
    sameRef(plan.plan_ref, binding.plan_ref) && sameRef(plan.policy_ref, binding.policy_ref);
  if (gate === 'CHANGE') return matchesPlan(s.plan) && s.plan.input_artifact_hash === binding.artifact_hash;
  if (gate === 'REVIEW' || gate === 'EXPORT') {
    const candidate = s.candidate;
    return !!candidate && candidate.run_id === run.run_id && matchesPlan(candidate.plan) &&
      candidate.candidate_artifact_hash === binding.artifact_hash &&
      candidate.candidate_artifact_hash === candidate.plan.expected_output_artifact_hash &&
      sameRef(candidate.review_ref, binding.review_ref);
  }
  return true;
}
const controls = (s: Snapshot) => {
  const run = selected(s);
  if (!run) return '';
  const buttons: string[] = [];
  if (has(run, 'RUN')) buttons.push(button('Review run permission', 'authorize', 'cw-primary', s.busy));
  if (has(run, 'CHANGE')) buttons.push(button('Review exact plan', 'plan', 'cw-primary', s.busy || !s.plan));
  if (has(run, 'REVIEW')) buttons.push(button('Review candidate', 'review', 'cw-primary', s.busy || !s.candidate));
  if (has(run, 'EXPORT')) buttons.push(button('Review export', 'export', 'cw-primary', s.busy || !s.candidate));
  if (has(run, 'CANCEL')) buttons.push(button('Cancel run', 'cancel', 'cw-ghost cw-danger', s.busy));
  if (run.owner_online && run.stage !== 'TERMINAL' && (run.pending_decision || s.reconciliationNeeded)) {
    buttons.push(button('Reconcile exact pending decision', 'reconcile', 'cw-ghost', s.busy));
  }
  if (!run.owner_online && run.stage !== 'TERMINAL' && !run.quarantined) {
    buttons.push(button('Review recovery', 'recovery', 'cw-ghost cw-danger', s.busy || !run.checkpoint));
  }
  return buttons.length ? `<div class="cw-controls">${buttons.join('')}</div>` : '';
};
const runRows = (run: RunView) => rows([
  ['RUN ID', run.run_id], ['SOURCE', run.source_label], ['STAGE', run.stage],
  ['MODE', run.mode], ['OUTCOME', run.outcome ?? 'No terminal outcome'],
  ['POLICY RECORD', run.policy_ref.record_hash],
  ['ARTIFACT', run.active_artifact ?? 'Not recorded at this stage'],
  ['CHECKPOINT', run.checkpoint ? `${run.checkpoint.sequence} · ${run.checkpoint.event_hash}` : 'Not recorded'],
  ['OWNER', run.owner_online ? 'Online' : 'Offline'],
  ['PENDING DECISION', run.pending_decision ? 'Retained for reconciliation' : 'None recorded'],
]);

function wash(ctx: ViewContext): string {
  const { draft, state: s } = ctx;
  const policy = s.policies.find(item => item.policy_id === draft.policy) ?? s.policies[0];
  const modelReady = !!policy?.model_profile_id && !!policy.model_name;
  const policyDetails = policy ? rows([
    ['CONFIGURATION', policy.configuration_digest],
    ['LOCAL MODEL', policy.model_name ? `${policy.model_name} · ${policy.model_profile_id}` : policy.model_profile_id ?? 'No model bound'],
    ['AUTOMATION', policy.automation_mode],
    ['MODEL BUDGET', `${policy.max_model_calls} calls · ${policy.max_context_tokens} context tokens`],
    ['PROTECTED PATHS', policy.protected_paths.join(', ') || 'None configured'],
  ]) + `<div class="cw-policy-rules">${policy.rules.map(rule => `<div class="cw-rule"><span>${escape(rule.category)} · ${escape(rule.rule_id)}</span><em>${escape(rule.action)}</em></div>`).join('')}</div>` :
    '<div class="cw-callout"><p>No local policy is available yet. Import the runner, then create or select a policy in Policy Studio.</p></div>';
  return header('WASH / NEW REQUEST', 'New wash', 'Select a Rust Cargo workspace and a registered policy.') +
    (draft.predecessor ? `<div class="cw-callout"><strong>New linked attempt</strong><p>Predecessor ${escape(draft.predecessor)} is retained. Select the source and policy again; this never resumes the old run.</p>
      ${button('Clear predecessor link', 'clear-link', 'cw-ghost')}</div>` : '') +
    `<div class="cw-columns"><div class="cw-stack"><section class="cw-panel"><div class="cw-panel-head"><span class="cw-number">01</span><h2>Source workspace</h2></div>
      <label class="cw-field">Absolute project directory<input class="cw-input cw-mono" id="source" value="${escape(draft.source)}" placeholder="/home/me/project" spellcheck="false"></label>
      <div class="cw-section-gap"><label class="cw-field">Include patterns, one per line<input class="cw-input cw-mono" id="include" value="${escape(draft.include)}"></label>
      <label class="cw-field">Exclude patterns, one per line<input class="cw-input cw-mono" id="exclude" value="${escape(draft.exclude)}"></label></div>
      <p class="cw-note">The original source remains unchanged. Scope is bound when the owner captures it.</p></section>
      <section class="cw-panel"><div class="cw-panel-head"><span class="cw-number">02</span><h2>Processing policy</h2></div>
      <label class="cw-field">Registered policy<select class="cw-select" id="policy" ${s.policies.length ? '' : 'disabled'}>${s.policies.map(item => `<option value="${escape(item.policy_id)}" ${item.policy_id === (policy?.policy_id ?? draft.policy) ? 'selected' : ''}>${escape(item.policy_id)}</option>`).join('')}</select></label>
      ${policyDetails}
      <div class="cw-rule"><span>Required attribution and protected notices</span><em>PRESERVE</em></div>
      <label class="cw-field cw-section-gap">Local model instruction<textarea class="cw-textarea" id="refactor" placeholder="Create/select a model-bound policy first" ${modelReady ? '' : 'disabled'}>${escape(draft.refactor)}</textarea></label>
      <label class="cw-field">Model target paths, one per line<input class="cw-input cw-mono" id="targets" value="${escape(draft.targets)}" ${modelReady ? '' : 'disabled'}></label>
      <label class="cw-field">Model context paths, one per line<input class="cw-input cw-mono" id="contexts" value="${escape(draft.contexts)}" ${modelReady ? '' : 'disabled'}></label>
      ${!modelReady ? '<p class="cw-note">Refactoring is enabled only for a policy bound to an installed model profile.</p>' : `<p class="cw-note">The selected policy binds ${escape(policy!.model_name)}. Qualification status is shown under Setup.</p>`}</section></div>
      <aside class="cw-aside"><section class="cw-panel"><span class="cw-caps">Execution contract</span>${rows([
        ['RUN AUTHORITY', 'Explicit permission after the owner records the run'],
        ['CHANGE', 'Separate exact-plan approval'], ['REVIEW', 'Validated candidate decision'],
        ['EXPORT', 'Separate destination and confirmation'],
      ])}</section><p class="cw-quiet">A model name or profile presence alone does not qualify inference.</p></aside></div>
      <div class="cw-actions"><span class="cw-small">Starting creates a pending run; it does not grant execution.</span>${button('Start pending wash', 'start', 'cw-primary', s.busy || !policy || s.owner?.running === true || s.history.some(item => item.stage !== 'TERMINAL'))}</div>`;
}

function policyStudio(ctx: ViewContext): string {
  const { state: s, draft } = ctx;
  const profiles = s.readiness?.model_profiles ?? [];
  const actionOptions = (selectedAction: string) => [
    ['REMOVE', 'Remove optional marker / metadata'], ['PRESERVE', 'Preserve'],
    ['HUMAN_REVIEW', 'Require human review'], ['BLOCK', 'Block the wash'],
  ].map(([value, label]) => `<option value="${value}" ${value === selectedAction ? 'selected' : ''}>${label}</option>`).join('');
  const catalog = s.policies.length ? s.policies.map(policy => `<article class="cw-policy-card"><span class="cw-caps">IMMUTABLE POLICY</span>
    <h2>${escape(policy.policy_id)}</h2>${rows([
      ['CONFIGURATION SHA-256', policy.configuration_digest],
      ['MODEL PROFILE', policy.model_profile_id ?? 'None'],
      ['MODEL', policy.model_name ?? (policy.model_profile_id ? 'Profile not installed' : 'Not bound')],
      ['AUTOMATION', policy.automation_mode],
      ['BUDGET', `${policy.max_model_calls} calls · ${policy.max_context_tokens} context tokens · ${policy.max_changed_files} changed files`],
      ['PROTECTED PATHS', policy.protected_paths.join(', ') || 'None'],
    ])}<div class="cw-policy-rules">${policy.rules.map(rule => `<div class="cw-rule"><span>${escape(rule.category)} · ${escape(rule.rule_id)}</span><em>${escape(rule.action)}</em></div>`).join('')}</div>
    <p class="cw-note">A wash records the exact selected policy in its provenance chain. Deriving another policy leaves this one unchanged.</p></article>`).join('') :
    '<div class="cw-state-box"><h2>Policies need a local runner setup</h2><p>Import the pinned runner bundle first. The built-in cleanup policy will then appear here.</p></div>';
  return header('POLICY / LOCAL RULES', 'Policy Studio', 'Choose what CodeWash may propose, bind a local model profile, and keep each policy version immutable.') +
    `<div class="cw-columns"><div class="cw-stack">${catalog}</div><aside class="cw-aside"><section class="cw-panel"><span class="cw-caps">DERIVE POLICY</span><h2>Create a new policy</h2>
      <p class="cw-note">This creates a validated copy from a registered policy. Existing policy IDs cannot be overwritten.</p>
      <label class="cw-field cw-section-gap">New policy ID<input class="cw-input cw-mono" id="policyName" value="${escape(draft.policyName)}" placeholder="e.g. local-refactor" spellcheck="false"></label>
      <label class="cw-field">Base policy<select class="cw-select" id="policyBase" ${s.policies.length ? '' : 'disabled'}>${s.policies.map(policy => `<option value="${escape(policy.policy_id)}" ${policy.policy_id === draft.policyBase ? 'selected' : ''}>${escape(policy.policy_id)}</option>`).join('')}</select></label>
      <label class="cw-field">Local model profile<select class="cw-select" id="policyModel"><option value="none" ${draft.policyModel === 'none' ? 'selected' : ''}>No model</option>${profiles.map(profile => `<option value="${escape(profile.profile_id)}" ${profile.profile_id === draft.policyModel ? 'selected' : ''}>${escape(profile.profile_id)} · ${escape(profile.model_name)} · ${escape(profile.profile_version)}</option>`).join('')}</select></label>
      <label class="cw-field">Optional code markers<select class="cw-select" id="markerAction">${actionOptions(draft.markerAction)}</select></label>
      <label class="cw-field">Optional generator metadata<select class="cw-select" id="metadataAction">${actionOptions(draft.metadataAction)}</select></label>
      <p class="cw-note">These controls apply only to registered optional markers and metadata. License notices, attribution, secrets, and protected content retain their own policy and validation controls.</p>
      <div class="cw-controls">${button('Create immutable policy', 'create-policy', 'cw-primary', s.busy || !s.policies.length)}</div></section>
      <section class="cw-panel cw-section-gap"><h2>Local model profiles</h2>${profiles.length ? profiles.map(profile => `<div class="cw-profile-card"><strong>${escape(profile.profile_id)}</strong>${rows([
        ['MODEL', profile.model_name], ['PROFILE VERSION', profile.profile_version],
        ['PROFILE DIGEST', profile.profile_digest], ['MODEL DIGEST', profile.model_digest], ['TOKENIZER DIGEST', profile.tokenizer_digest],
      ])}</div>`).join('') : '<p class="cw-note">No model profile is installed. Setup imports pinned local bundles only; it does not download or select a model automatically.</p>'}</section></aside></div>`;
}

function runs(ctx: ViewContext): string {
  const { state: s, historyQuery, historyFilter } = ctx;
  const list = s.history.filter(item =>
    (historyFilter === 'all' || (historyFilter === 'terminal') === (item.stage === 'TERMINAL')) &&
    `${item.run_id} ${item.source_label} ${item.stage} ${item.outcome ?? ''}`.toLowerCase().includes(historyQuery.toLowerCase()));
  const listing = s.loading && !s.history.length ? '<p role="status">Loading verified runs…</p>' : !list.length
    ? '<div class="cw-state-box"><h2>No matching retained runs</h2><p>Start a wash or change the filter.</p></div>'
    : `<div class="cw-live-list">${list.map(item => `<article><span class="cw-caps">${escape(item.mode)} · ${escape(item.stage)}</span><h2>${escape(item.source_label)}</h2>
      <p class="cw-mono">${escape(item.run_id)}</p><p>${escape(item.outcome ?? 'In progress')} · checkpoint ${escape(item.checkpoint.sequence)}</p>
      <button class="cw-button" type="button" data-run="${escape(item.run_id)}">Open verified run</button></article>`).join('')}</div>`;
  return header('RUNS / RETAINED HISTORY', 'Run history', 'Read verified local attempts; opening a row never resumes execution.') +
    `<section class="cw-panel"><div class="cw-history-controls"><label class="cw-field">Search<input class="cw-input" id="historyQuery" type="search" value="${escape(historyQuery)}" placeholder="Run ID or source"></label>
      <label class="cw-field">Status<select class="cw-select" id="historyFilter"><option value="all" ${historyFilter === 'all' ? 'selected' : ''}>All</option><option value="active" ${historyFilter === 'active' ? 'selected' : ''}>Active</option><option value="terminal" ${historyFilter === 'terminal' ? 'selected' : ''}>Terminal</option></select></label></div>
      <div class="cw-section-gap">${listing}</div></section><div class="cw-actions">${button('Verify an exported bundle', 'verify')}${button('New wash', 'wash', 'cw-primary')}</div>`;
}

function detail(ctx: ViewContext): string {
  const { state: s } = ctx; const run = selected(s);
  if (!run) return header('RUNS / DETAIL', 'Run unavailable', 'Select a verified run from history.');
  const linked = run.stage === 'TERMINAL' && !run.quarantined
    ? button('Start linked new attempt', 'start-linked', 'cw-primary') : '';
  return header('RUNS / DETAIL', 'Run detail', 'Current verified run projection and authority state.') +
    (run.quarantined ? '<div class="cw-callout cw-error">This retained run is quarantined. Do not use it as a verified result.</div>' : '') +
    `<div class="cw-columns"><section class="cw-panel"><h2>${escape(run.source_label)}</h2>${runRows(run)}</section>
    <aside class="cw-aside"><section class="cw-panel"><h2>Authority</h2>${rows([
      ['AVAILABLE GATES', run.allowed_gates.join(', ') || 'None'],
      ['PREDECESSOR', run.predecessor_run_id ?? 'None'],
      ['PLAN', s.plan?.plan_ref.record_hash ?? 'Unavailable'],
      ['CANDIDATE', s.candidate?.candidate_artifact_hash ?? 'Unavailable'],
    ])}</section></aside></div>${controls(s)}<div class="cw-actions">${button('Back to history', 'runs')}${button('Refresh verified view', 'refresh')}${linked}</div>`;
}

function monitor(ctx: ViewContext): string {
  const { state: s } = ctx; const run = selected(s);
  if (!run) return header('WASH / CURRENT RUN', 'Waiting for a run', 'No active run is available yet.') + button('Refresh', 'refresh');
  return header('WASH / CURRENT RUN', 'Run monitor', 'Only the current native owner may admit a gate decision.') +
    (!run.owner_online && run.stage !== 'TERMINAL'
      ? '<div class="cw-callout cw-error"><strong>Owner offline</strong><p>Inspect the retained run. Reconcile an exact pending decision if possible, or review recovery to close this attempt. Nothing resumes automatically.</p></div>' : '') +
    `<section class="cw-panel"><span class="cw-caps">${escape(run.run_id)}</span><h2>${escape(run.source_label)}</h2>
      ${runRows(run)}</section>${controls(s)}<div class="cw-actions">${button('Run history', 'runs')}${button('Refresh verified view', 'refresh')}</div>`;
}

function recovery(ctx: ViewContext): string {
  const { state: s } = ctx; const run = selected(s);
  if (!run) return header('RUNS / RECOVERY', 'Recovery unavailable', 'Select a verified retained run first.');
  const eligible = !run.owner_online && run.stage !== 'TERMINAL' && !run.quarantined && !!run.checkpoint;
  return header('RUNS / RECOVERY', 'Close interrupted run', 'Verify the retained checkpoint before closing this attempt.') +
    `<div class="cw-callout cw-error"><strong>No replay or resume</strong><p>Recovery verifies the journal and any matching completed publication. Unconfirmed effects remain uncertain. The old attempt becomes terminal; a fresh linked run needs new source, policy and authority.</p></div>
    <section class="cw-panel"><h2>Exact retained run</h2>${runRows(run)}</section>
    ${run.pending_decision ? '<div class="cw-callout"><p>An exact decision request is still retained. Reconcile it with the owner when possible; recovery does not erase that marker.</p></div>' : ''}
    <div class="cw-actions">${button('Back to detail', 'detail')}${button('Refresh before recovery', 'refresh')}
      ${button('Recover and close this run', 'recover-confirm', 'cw-danger', !eligible || s.busy)}</div>`;
}

function proposalList(plan: Plan, index: number): string {
  const choice = plan.proposals[index] ?? plan.proposals[0];
  if (!choice) return '<div class="cw-state-box">This plan records no text replacements. Review its hashes and limitations.</div>';
  const tabs = plan.proposals.map((item, i) => `<button type="button" class="cw-button" data-proposal="${i}" aria-pressed="${i === index}">${escape(item.path)}</button>`).join('');
  const withheld = choice.withheld_reason ? `<p class="cw-error">Text withheld: ${escape(choice.withheld_reason)}. Verify the record before approving.</p>` : '';
  const findings = choice.finding_refs.length
    ? `<section class="cw-section-gap"><h3>Finding evidence</h3><ul class="cw-note">${choice.finding_refs.map(reference =>
      `<li><span class="cw-mono">${escape(reference.record_id)}</span><br><span class="cw-mono">${escape(reference.record_hash)}</span></li>`).join('')}</ul></section>`
    : '<p class="cw-note">No finding record is attached. This proposal may be bound to an explicit refactoring request; review the exact plan and any recorded model call.</p>';
  const pane = (label: string, value: string | null, hash: string) => `<section><span class="cw-caps">${label} · ${escape(hash)}</span>
    ${value === null ? '<pre class="cw-withheld">Text unavailable. Compare the recorded hashes and limitations.</pre>' : `<pre>${escape(value)}</pre>`}</section>`;
  return `<div class="cw-files">${tabs}</div><section class="cw-panel"><h2>${escape(choice.path)} · ${escape(choice.action)}</h2>
    ${rows([['PROPOSAL', choice.proposal_id], ['FINDINGS', String(choice.finding_refs.length)]])}${findings}${withheld}
    <div class="cw-live-diff">${pane('BEFORE', choice.before_utf8, choice.before_hash)}${pane('AFTER', choice.after_utf8, choice.after_hash)}</div></section>`;
}

const reviewScope = '<div class="cw-callout cw-section-gap"><strong>Whole-plan review</strong><p>Plan approval applies to the complete recorded replacement set. Candidate review does not carry individual preserve, remove, or override choices. Each finding link remains immutable evidence for its proposal.</p></div>';

function selectedPreservation(ctx: ViewContext, item: Plan): string {
  if (!item.supports_selected_preservation) return '';
  const { state: s, preservedProposalIds } = ctx;
  const selected = item.proposals.filter(proposal => preservedProposalIds.has(proposal.proposal_id));
  const usable = selected.length > 0 && selected.length < item.proposals.length;
  const available = canDecide(s, 'CHANGE');
  return `<section class="cw-panel cw-section-gap cw-preservation"><h2>Retain selected source files</h2>
    <p class="cw-note">This deterministic plan can retain a proper subset before any source mutation. CodeWash records the selected proposal IDs as immutable review evidence, removes those replacements, then returns a fresh narrower plan to the CHANGE gate. It does not approve or apply that new plan.</p>
    <fieldset class="cw-preserve-list"><legend>Select files to retain unchanged</legend>${item.proposals.map(proposal => {
      const checked = preservedProposalIds.has(proposal.proposal_id);
      return `<label class="cw-preserve-option ${checked ? 'is-selected' : ''}"><input type="checkbox" data-preserve-proposal="${escape(proposal.proposal_id)}" ${checked ? 'checked' : ''} ${available ? '' : 'disabled'}>
        <span><strong>${escape(proposal.path)}</strong><small>${escape(proposal.proposal_id)}</small></span></label>`;
    }).join('')}</fieldset>
    <div class="cw-actions"><span class="cw-note">${selected.length} of ${item.proposals.length} source proposals selected</span>
      ${button('Retain selected source and create a narrower plan', 'preserve-selected', 'cw-ghost', !available || !usable)}</div></section>`;
}

function plan(ctx: ViewContext): string {
  const { state: s } = ctx; const item = s.plan; const run = selected(s);
  if (!item || !run) return header('WASH / PLAN', 'Plan unavailable', 'Refresh the run before viewing a decision.') + button('Refresh', 'refresh');
  const withheld = item.proposals.some(p => p.before_utf8 === null || p.after_utf8 === null);
  return header('WASH / PLAN DECISION', 'Review the plan', 'Approve the complete recorded replacement plan, or retain an eligible subset before any mutation.') +
    `<section class="cw-panel"><h2>Exact plan binding</h2>${rows([
      ['RUN', item.run_id], ['PLAN', item.plan_ref.record_hash], ['POLICY', item.policy_ref.record_hash],
      ['INPUT', item.input_artifact_hash], ['EXPECTED OUTPUT', item.expected_output_artifact_hash],
      ['PROPOSALS', String(item.proposals.length)], ['MODEL CALLS', String(item.model_call_refs.length)],
    ])}</section>
    <section class="cw-panel cw-section-gap"><h2>Model used for this plan</h2>${item.model_calls.length ? item.model_calls.map(call => `<article class="cw-model-call">${rows([
      ['PROFILE', call.serving_profile], ['MODEL', call.model_name], ['REVISION', call.model_revision ?? 'Not recorded'],
      ['MODEL DIGEST', call.model_digest ?? 'Not recorded'], ['IDENTITY BASIS', call.identity_status],
      ['MODEL CALL RECORD', call.record_ref.record_hash],
    ])}</article>`).join('') : '<p class="cw-note">This plan has no model-call records. Cleanup was performed by registered deterministic rules.</p>'}</section>
    <div class="cw-section-gap">${proposalList(item, ctx.proposalIndex)}</div>${selectedPreservation(ctx, item)}${reviewScope}${limitations(item.limitations)}
    ${withheld ? '<div class="cw-callout cw-error">Some replacement text is withheld or unavailable. This screen cannot authorize a blind plan.</div>' : ''}
    <div class="cw-actions">${button('Back to run', 'monitor')}${button('Approve complete plan', 'approve-plan', 'cw-primary', !canDecide(s, 'CHANGE') || withheld)}</div>`;
}

function review(ctx: ViewContext): string {
  const { state: s } = ctx; const item: Candidate | null = s.candidate; const run = selected(s);
  if (!item || !run) return header('WASH / CANDIDATE', 'Candidate unavailable', 'A validated candidate is required.') + button('Refresh', 'refresh');
  const withheld = item.plan.proposals.some(p => p.before_utf8 === null || p.after_utf8 === null);
  return header('WASH / CANDIDATE DECISION', 'Review the candidate', 'Review the recorded changes and validation references before deciding.') +
    `<section class="cw-panel"><h2>Candidate evidence</h2>${rows([
      ['RUN', item.run_id], ['CANDIDATE', item.candidate_artifact_hash],
      ['PLAN', item.plan.plan_ref.record_hash], ['VALIDATION RECORDS', String(item.validation_refs.length)],
      ['REVIEW RECORD', item.review_ref?.record_hash ?? 'Not yet recorded'],
    ])}</section><div class="cw-section-gap">${proposalList(item.plan, ctx.proposalIndex)}</div>${reviewScope}${limitations(item.limitations)}
    ${withheld ? '<div class="cw-callout cw-error">Some replacement text is unavailable. This screen cannot approve an unseen candidate.</div>' : ''}
    <div class="cw-actions"><div class="cw-buttons">${button('Back to run', 'monitor')}${button('Reject candidate', 'reject', 'cw-ghost cw-danger', !canDecide(s, 'REVIEW'))}
      ${button('Request rework', 'rework', 'cw-ghost', !canDecide(s, 'REVIEW'))}</div>
      ${button('Approve candidate for export', 'approve-candidate', 'cw-primary', !canDecide(s, 'REVIEW') || withheld)}</div>`;
}

function exportScreen(ctx: ViewContext): string {
  const { state: s, draft } = ctx; const item = s.candidate; const run = selected(s);
  if (!item || !run) return header('WASH / EXPORT', 'Export unavailable', 'A reviewed candidate is required.') + button('Refresh', 'refresh');
  return header('WASH / EXPORT DECISION', 'Export the candidate', 'Choose a new absolute directory and confirm this publication separately.') +
    `<div class="cw-columns"><section class="cw-panel"><h2>New destination</h2>
      <label class="cw-field">Output directory<input class="cw-input cw-mono" id="destination" value="${escape(draft.destination)}" placeholder="/home/me/exports/project-washed" spellcheck="false"></label>
      <p class="cw-note">Source, evidence and receipt are published together. The original workspace stays unchanged.</p></section>
      <aside class="cw-aside"><section class="cw-panel"><span class="cw-caps">Exact candidate</span>${rows([
        ['RUN', run.run_id], ['CANDIDATE', item.candidate_artifact_hash],
        ['REVIEW', item.review_ref?.record_hash ?? 'Review record unavailable'],
      ])}</section></aside></div>${limitations(item.limitations)}
      <div class="cw-actions">${button('Back to run', 'monitor')}${button('Confirm export destination', 'export-decision', 'cw-primary', !canDecide(s, 'EXPORT') || !item.review_ref)}</div>`;
}

function verify(ctx: ViewContext): string {
  const { state: s, draft } = ctx; const view = s.verification;
  return header('EVIDENCE / VERIFICATION', 'Verify a bundle', 'Verify an exported source/evidence bundle from an absolute path.') +
    `<section class="cw-panel"><label class="cw-field">Bundle directory<input class="cw-input cw-mono" id="verifyPath" value="${escape(draft.verifyPath)}" placeholder="/home/me/exports/project-washed" spellcheck="false"></label>
      <div class="cw-controls">${button('Verify local bundle', 'verify-bundle', 'cw-primary', s.busy)}</div></section>` +
    (view ? `<section class="cw-panel cw-section-gap"><h2>Recorded verification</h2>${rows([
      ['PATH', s.verificationPath ?? ''], ['SOURCE VERIFIED', String(view.source_verified)],
      ['RECEIPT VERIFIED', String(view.receipt_verified)], ['RECORD CONSISTENCY', String(view.record_consistency)],
      ['FULL HISTORY REPLAYABLE', String(view.full_history_replayable)],
      ['OUTPUT ARTIFACT', view.output_artifact_hash], ['MANIFEST', view.manifest_ref.record_hash],
      ['RECEIPT', view.receipt_ref?.record_hash ?? 'Not present'],
    ])}</section>${limitations(view.limitations)}` : '');
}

function setup(ctx: ViewContext): string {
  const { state: s, draft } = ctx;
  const readiness = s.readiness;
  const active = s.history.find(item => item.stage !== 'TERMINAL');
  const available = !s.busy && !s.loading && !s.owner?.running && !active;
  const result = s.setupResult;
  return header('SETUP / LOCAL RUNTIME', 'Runtime setup', 'Import a local pinned bundle, check the host and measure the selected profile.') +
    `<div class="cw-columns"><section class="cw-panel"><h2>Observed readiness</h2>${rows([
      ['RUNNER PROFILE', readiness?.installed_runner_profile ?? 'Not installed'],
      ['MODEL COUNT', readiness?.installed_model_count ?? 'Unavailable'],
      ['QUALIFICATION', readiness?.qualification ?? 'Unavailable'],
      ['OWNER', s.owner?.status ?? 'Unavailable'],
    ])}</section><aside class="cw-aside"><section class="cw-panel"><h2>Sequence</h2>
      <p class="cw-note">1. Choose an explicitly provisioned local runner or model bundle and its exact profile name.</p>
      <p class="cw-note">2. Import it, run a read-only host check, then measure qualification for the same profile.</p>
      <p class="cw-note">Provisioning and one profile measurement do not certify a full wash or release.</p></section></aside></div>
      <section class="cw-panel cw-section-gap"><h2>Installed model identities</h2>${readiness?.model_profiles.length ? readiness.model_profiles.map(profile => `<article class="cw-profile-card"><strong>${escape(profile.profile_id)} · ${escape(profile.model_name)}</strong>${rows([
        ['PROFILE VERSION', profile.profile_version], ['PROFILE DIGEST', profile.profile_digest],
        ['MODEL DIGEST', profile.model_digest], ['TOKENIZER DIGEST', profile.tokenizer_digest],
      ])}</article>`).join('') : '<p class="cw-note">No installed model profile is available. Import a pinned model bundle to use local inference.</p>'}</section>
      ${limitations(readiness?.limitations ?? [])}
      <section class="cw-panel cw-section-gap"><h2>Selected local profile</h2>
        <label class="cw-field cw-section-gap">Profile name<input class="cw-input cw-mono" id="setupProfile" value="${escape(draft.setupProfile)}" placeholder="Exact profile ID from the bundle" spellcheck="false"></label>
        <label class="cw-field">Absolute bundle directory (import only)<input class="cw-input cw-mono" id="setupBundle" value="${escape(draft.setupBundle)}" placeholder="/home/me/pinned-bundle" spellcheck="false"></label>
        <div class="cw-controls">${button('Import local bundle', 'setup-import', 'cw-primary', !available)}
          ${button('Check host', 'setup-doctor', '', !available)}
          ${button('Measure profile qualification', 'setup-qualify', '', !available)}</div>
        <p class="cw-note">No download or automatic model selection occurs. Import and qualification require separate confirmations.</p>
      </section>
      ${active ? `<div class="cw-callout cw-error cw-section-gap"><p>Run ${escape(active.run_id)} is not terminal. Inspect or recover it before changing local setup.</p></div>` : ''}
      ${result ? `<section class="cw-panel cw-section-gap" role="status"><h2>${result.success ? 'Profile action completed' : 'Profile action not completed'}</h2>
        ${rows([['ACTION', result.action], ['PROFILE', result.profile], ['RESULT', result.message]])}${limitations(result.limitations)}</section>` : ''}
      <div class="cw-actions">${button('Refresh readiness', 'refresh')}${button('New wash', 'wash', 'cw-primary')}</div>`;
}

function settings(s: Snapshot): string {
  const selectedTheme = s.preferences?.theme ?? 'system';
  return header('SETTINGS / APPEARANCE', 'Preferences', 'Native presentation settings are stored privately on this device.') +
    `<section class="cw-panel"><h2>Theme</h2><div class="cw-controls">${(['dark', 'light', 'system'] as const).map(theme =>
      `<button type="button" class="cw-button" data-theme-choice="${theme}" aria-pressed="${selectedTheme === theme}" ${s.busy ? 'disabled' : ''}>${theme.charAt(0).toUpperCase() + theme.slice(1)}</button>`).join('')}</div>
      <p class="cw-note">Text and surfaces follow the selected palette. System follows the device theme.</p></section>
      <section class="cw-panel cw-section-gap"><h2>Navigation</h2><p class="cw-note">Collapse the sidebar to CodeWash outline icons. The toggle stays beside the name.</p>
      ${button(s.preferences?.sidebar_collapsed ? 'Expand sidebar' : 'Collapse sidebar', 'toggle-sidebar')}</section>`;
}

export function renderApp(ctx: ViewContext): string {
  const { state: s, screen } = ctx;
  const active = screen === 'runs' || screen === 'detail' || screen === 'verify' || screen === 'recovery' ? 'runs' :
    screen === 'setup' ? 'setup' : screen === 'policies' ? 'policies' : screen === 'settings' ? 'settings' : 'wash';
  const nav = (['wash', 'policies', 'runs', 'setup'] as const).map(key =>
    `<button type="button" data-action="${key}" aria-label="${key}" ${active === key ? 'aria-current="page"' : ''}>${icon(key)}<span class="cw-nav-label">${key === 'wash' ? 'Wash' : key === 'runs' ? 'Runs' : key === 'policies' ? 'Policies' : 'Setup'}</span></button>`).join('');
  const label: Record<Screen, string> = { wash: 'New wash', runs: 'Run history', setup: 'Runtime setup',
    settings: 'Preferences', monitor: 'Run monitor', plan: 'Plan review', review: 'Candidate review',
    export: 'Export', detail: 'Run detail', verify: 'Bundle verification', recovery: 'Run recovery', policies: 'Policy Studio' };
  const body = { wash: () => wash(ctx), runs: () => runs(ctx), setup: () => setup(ctx),
    settings: () => settings(s), monitor: () => monitor(ctx), plan: () => plan(ctx),
    review: () => review(ctx), export: () => exportScreen(ctx), detail: () => detail(ctx),
    verify: () => verify(ctx), recovery: () => recovery(ctx), policies: () => policyStudio(ctx) }[screen]();
  return `<div class="cw-shell"><aside class="cw-sidebar"><div class="cw-sidebar-head"><button type="button" class="cw-toggle" data-action="toggle-sidebar"
      aria-label="${s.preferences?.sidebar_collapsed ? 'Expand sidebar' : 'Collapse sidebar'}" aria-controls="cw-nav cw-settings-nav" aria-expanded="${!s.preferences?.sidebar_collapsed}" title="${s.preferences?.sidebar_collapsed ? 'Expand sidebar' : 'Collapse sidebar'}">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 4h14v16H5zM9 4v16M12 9h5M12 13h5"/></svg></button>
      <strong class="cw-brand">Code<span>Wash</span></strong></div><div class="cw-edition">LOCAL DESKTOP</div>
      <nav id="cw-nav" class="cw-nav" aria-label="Primary navigation">${nav}</nav>
      <div class="cw-sidebar-utility"><nav id="cw-settings-nav" class="cw-nav cw-settings-nav" aria-label="Utility navigation">
        <button type="button" data-action="settings" aria-label="settings" title="Settings" ${active === 'settings' ? 'aria-current="page"' : ''}>${icon('settings')}<span class="cw-nav-label">Settings</span></button>
      </nav>
      <div class="cw-sidebottom"><span>VERIFIED LOCAL STATE</span><span>${escape(s.owner?.status ?? 'OWNER UNAVAILABLE')}</span></div></div></aside>
      <div class="cw-work"><header class="cw-topbar"><div>Workspace <span aria-hidden="true">/</span> <strong>${label[screen]}</strong></div>
      <span class="cw-badge">DEVELOPMENT BUILD</span></header><main class="cw-main" id="cw-main">
      ${s.error ? `<div class="cw-callout cw-error" role="alert"><strong>Native operation unavailable</strong><p>${escape(s.error)}</p></div>` : ''}
      ${s.notice ? `<div class="cw-callout" role="status"><p>${escape(s.notice)}</p></div>` : ''}
      ${body}</main></div></div>`;
}
