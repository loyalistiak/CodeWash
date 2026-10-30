// F179: Screen trust checks for escaped evidence and decision visibility.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { blankDraft, canDecide, landing, renderApp } from '../src/screens.ts';

const digest = char => `sha256:${char.repeat(64)}`;
const runId = '11111111-1111-4111-8111-111111111111';
const reference = char => ({ record_id: runId, record_hash: digest(char) });

function fixture() {
  const run = {
    run_id: runId, mode: 'WASH', stage: 'AWAITING_AUTHORIZATION', outcome: null,
    source_label: '<img src=x onerror=alert(1)>', policy_ref: reference('a'),
    predecessor_run_id: null, checkpoint: { sequence: '1', event_hash: digest('b') },
    active_artifact: digest('c'), owner_online: true, quarantined: false, pending_decision: false,
    allowed_gates: ['CHANGE', 'CANCEL'],
    binding: { run_id: runId, stage: 'AWAITING_AUTHORIZATION', policy_ref: reference('a'),
      checkpoint: { sequence: '1', event_hash: digest('b') }, artifact_hash: digest('c'), plan_ref: reference('d'), review_ref: null },
  };
  const plan = {
    run_id: runId, plan_ref: reference('d'), input_artifact_hash: digest('c'),
    expected_output_artifact_hash: digest('e'), policy_ref: reference('a'),
    proposals: [{ proposal_id: runId, action: 'REMOVE', path: 'src/lib.rs',
      before_hash: digest('c'), after_hash: digest('e'), finding_refs: [],
      before_utf8: '<script>alert(1)</script>', after_utf8: 'fn safe() {}',
      withheld_reason: null }], model_call_refs: [], model_calls: [],
    supports_selected_preservation: false, limitations: [],
  };
  const state = {
    owner: { running: true, status: 'RUNNING' }, readiness: null, policies: [], history: [],
    selected: run, plan, candidate: null, verification: null, verificationPath: null,
    preferences: { theme: 'dark', sidebar_collapsed: false }, loading: false,
    busy: false, error: null, notice: null, reconciliationNeeded: false, setupResult: null,
  };
  return { state, context: { screen: 'plan', state, draft: { ...blankDraft },
    proposalIndex: 0, preservedProposalIds: new Set(), historyQuery: '', historyFilter: 'all' } };
}

test('native evidence text and source labels are escaped, with the current plan gate available', () => {
  const { context } = fixture();
  const html = renderApp(context);
  assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.doesNotMatch(html, /<img src=x/);
  assert.match(html, /data-action="approve-plan"[^>]*>/);
  assert.doesNotMatch(html, /data-action="approve-plan"[^>]*disabled/);
});

test('missing live binding or withheld replacement blocks plan approval', () => {
  const { state, context } = fixture();
  state.plan.proposals[0].after_utf8 = null;
  state.plan.proposals[0].withheld_reason = 'POSSIBLE_SECRET';
  let html = renderApp(context);
  assert.match(html, /This screen cannot authorize a blind plan/);
  assert.match(html, /data-action="approve-plan"[^>]*disabled/);
  state.plan.proposals[0].after_utf8 = 'fn safe() {}';
  state.selected = { ...state.selected, owner_online: false, binding: null, allowed_gates: [] };
  html = renderApp(context);
  assert.match(html, /data-action="approve-plan"[^>]*disabled/);
});

test('plan actions reject evidence that differs from the current live binding', () => {
  const mutations = [
    state => { state.plan.run_id = '33333333-3333-4333-8333-333333333333'; },
    state => { state.plan.plan_ref.record_hash = digest('f'); },
    state => { state.plan.plan_ref.record_id = '33333333-3333-4333-8333-333333333333'; },
    state => { state.plan.policy_ref.record_hash = digest('f'); },
    state => { state.plan.input_artifact_hash = digest('f'); },
    state => { state.selected.pending_decision = true; },
    state => { state.selected.binding.checkpoint.sequence = '2'; },
    state => { state.reconciliationNeeded = true; },
  ];
  for (const mutate of mutations) {
    const { state, context } = fixture();
    state.plan.supports_selected_preservation = true;
    state.plan.proposals.push({ ...state.plan.proposals[0],
      proposal_id: '33333333-3333-4333-8333-333333333333', path: 'src/main.rs' });
    context.preservedProposalIds.add(runId);
    mutate(state);
    assert.equal(canDecide(state, 'CHANGE'), false);
    const html = renderApp(context);
    assert.match(html, /data-action="approve-plan"[^>]*disabled/);
    assert.match(html, /data-action="preserve-selected"[^>]*disabled/);
  }
});

test('candidate decisions reject stale candidate, plan, policy and review bindings', () => {
  const mutations = [
    state => { state.candidate.run_id = '33333333-3333-4333-8333-333333333333'; },
    state => { state.candidate.candidate_artifact_hash = digest('f'); },
    state => { state.candidate.plan.plan_ref.record_hash = digest('f'); },
    state => { state.candidate.plan.policy_ref.record_hash = digest('f'); },
    state => { state.candidate.review_ref = reference('f'); },
    state => { state.selected.pending_decision = true; },
  ];
  for (const mutate of mutations) {
    const { state, context } = fixture();
    context.screen = 'review';
    state.selected.stage = state.selected.binding.stage = 'AWAITING_REVIEW';
    state.selected.active_artifact = state.selected.binding.artifact_hash = digest('e');
    state.selected.allowed_gates = ['REVIEW', 'CANCEL'];
    state.candidate = { run_id: runId, candidate_artifact_hash: digest('e'),
      plan: state.plan, validation_refs: [reference('b')], review_ref: null, limitations: [] };
    mutate(state);
    assert.equal(canDecide(state, 'REVIEW'), false);
    const html = renderApp(context);
    for (const action of ['approve-candidate', 'rework', 'reject']) {
      assert.match(html, new RegExp(`data-action="${action}"[^>]*disabled`));
    }
  }
});

test('matched candidate permits review and export, but stale export evidence is blocked', () => {
  const { state, context } = fixture();
  context.screen = 'review';
  state.selected.stage = state.selected.binding.stage = 'AWAITING_REVIEW';
  state.selected.active_artifact = state.selected.binding.artifact_hash = digest('e');
  state.selected.allowed_gates = ['REVIEW', 'CANCEL'];
  state.candidate = { run_id: runId, candidate_artifact_hash: digest('e'),
    plan: state.plan, validation_refs: [reference('b')], review_ref: null, limitations: [] };
  assert.equal(canDecide(state, 'REVIEW'), true);
  assert.doesNotMatch(renderApp(context), /data-action="approve-candidate"[^>]*disabled/);
  context.screen = 'export';
  state.selected.stage = state.selected.binding.stage = 'AWAITING_REVIEW';
  state.selected.allowed_gates = ['EXPORT', 'CANCEL'];
  state.selected.binding.review_ref = reference('f');
  state.candidate.review_ref = reference('f');
  assert.equal(canDecide(state, 'EXPORT'), true);
  assert.doesNotMatch(renderApp(context), /data-action="export-decision"[^>]*disabled/);
  state.candidate.review_ref = reference('b');
  assert.equal(canDecide(state, 'EXPORT'), false);
  assert.match(renderApp(context), /data-action="export-decision"[^>]*disabled/);
});

test('first use presents local setup actions without claiming a qualified model', () => {
  const { state, context } = fixture();
  state.readiness = { installed_runner_profile: null, installed_model_count: 0,
    model_profiles: [], qualification: 'NOT_INSTALLED', limitations: ['Explicit local setup is required'] };
  assert.equal(landing({ ...state, selected: null }), 'setup');
  assert.equal(landing(state), 'monitor');
  context.screen = 'setup';
  context.draft.setupProfile = '<img src=x onerror=alert(1)>';
  let html = renderApp(context);
  assert.match(html, /data-action="setup-import"/);
  assert.match(html, /No download or automatic model selection occurs/);
  assert.doesNotMatch(html, /<img src=x/);
  state.history = [{ run_id: runId, stage: 'AWAITING_AUTHORIZATION' }];
  html = renderApp(context);
  assert.match(html, /data-action="setup-import"[^>]*disabled/);
  assert.match(html, /Inspect or recover it before changing local setup/);
});

test('Policy Studio shows the registered cleanup controls and derives a fresh immutable policy', () => {
  const { state, context } = fixture();
  const profile = { profile_id: 'cw-qwen-coder-small-v1', profile_version: '1.0.0',
    profile_digest: digest('1'), model_name: 'qwen-coder:1.5b', model_digest: digest('2'),
    tokenizer_digest: digest('3') };
  state.readiness = { installed_runner_profile: 'runner@1', installed_model_count: 1,
    model_profiles: [profile], qualification: 'NOT_MEASURED', limitations: [] };
  state.policies = [{ policy_id: 'approved-cleanup', configuration_digest: digest('4'),
    model_profile_id: null, model_name: null, automation_mode: 'REVIEW_EACH_PLAN',
    rules: [{ rule_id: 'registered-markers', category: 'EXPLICIT_MARKER', action: 'REMOVE', reason_code: 'PROFILE_OPTIONAL_MARKER' },
      { rule_id: 'registered-metadata', category: 'METADATA', action: 'REMOVE', reason_code: 'PROFILE_OPTIONAL_METADATA' }],
    protected_paths: ['LICENSE'], max_model_calls: '0', max_context_tokens: '0', max_changed_files: '8' }];
  context.screen = 'policies';
  const html = renderApp(context);
  assert.match(html, /Policy Studio/);
  assert.match(html, /data-action="create-policy"/);
  assert.match(html, /registered-markers/);
  assert.match(html, /optional generator metadata/i);
  assert.match(html, /qwen-coder:1\.5b/);
  assert.match(html, new RegExp(digest('3')));
  assert.match(html, /immutable policy/i);
  assert.match(html, /attribution, secrets, and protected content retain their own policy/);
});

test('plan review identifies the exact model call and its recorded identity status', () => {
  const { state, context } = fixture();
  const modelRef = reference('f');
  state.plan.model_call_refs = [modelRef];
  state.plan.model_calls = [{ record_ref: modelRef, serving_profile: 'cw-qwen-coder-small-v1',
    model_name: 'qwen-coder:1.5b', model_revision: 'rev-7', model_digest: digest('7'),
    identity_status: 'OBSERVED' }];
  const html = renderApp(context);
  assert.match(html, /Model used for this plan/);
  assert.match(html, /cw-qwen-coder-small-v1/);
  assert.match(html, /qwen-coder:1\.5b/);
  assert.match(html, /OBSERVED/);
  assert.match(html, new RegExp(digest('7')));
});

test('proposal review exposes immutable finding evidence without inventing per-proposal controls', () => {
  const { state, context } = fixture();
  const finding = reference('f');
  state.plan.proposals[0].finding_refs = [finding];
  const html = renderApp(context);
  assert.match(html, /Finding evidence/);
  assert.match(html, new RegExp(finding.record_id));
  assert.match(html, new RegExp(finding.record_hash));
  assert.match(html, /Whole-plan review/);
  assert.match(html, /Candidate review does not carry individual preserve, remove, or override choices/);
  assert.doesNotMatch(html, /data-action="(?:preserve|remove|override)-proposal"/);
});

test('eligible deterministic plan permits an exact selected-source replan', () => {
  const { state, context } = fixture();
  const secondProposal = '33333333-3333-4333-8333-333333333333';
  state.plan.proposals.push({ proposal_id: secondProposal, action: 'REMOVE', path: 'src/main.rs',
    before_hash: digest('a'), after_hash: digest('b'), finding_refs: [],
    before_utf8: '// Generated by Sample\nfn main() {}', after_utf8: 'fn main() {}', withheld_reason: null });
  state.plan.supports_selected_preservation = true;
  context.preservedProposalIds = new Set([runId]);
  const html = renderApp(context);
  assert.match(html, /Retain selected source files/);
  assert.match(html, new RegExp(`data-preserve-proposal="${runId}"[^>]*checked`));
  assert.match(html, new RegExp(`data-preserve-proposal="${secondProposal}"`));
  assert.match(html, /1 of 2 source proposals selected/);
  assert.match(html, /data-action="preserve-selected"[^>]*>/);
  assert.doesNotMatch(html, /data-action="preserve-selected"[^>]*disabled/);
});

test('primary navigation exposes labeled keyboard controls and one current location', () => {
  const { context } = fixture();
  context.screen = 'setup';
  const html = renderApp(context);
  for (const action of ['wash', 'policies', 'runs', 'setup']) {
    assert.match(html, new RegExp(`<button type="button" data-action="${action}" aria-label="${action}"`));
  }
  assert.match(html, /<nav id="cw-nav" class="cw-nav" aria-label="Primary navigation">[\s\S]*data-action="setup"/);
  assert.match(html, /<div class="cw-sidebar-utility"><nav id="cw-settings-nav" class="cw-nav cw-settings-nav" aria-label="Utility navigation">[\s\S]*data-action="settings" aria-label="settings" title="Settings"/);
  assert.doesNotMatch(html.match(/<nav id="cw-nav"[\s\S]*?<\/nav>/)?.[0] ?? '', /data-action="settings"/);
  assert.equal((html.match(/aria-current="page"/g) ?? []).length, 1);
  assert.match(html, /data-action="setup" aria-label="setup" aria-current="page"/);
  assert.match(html, /class="cw-toggle"[^>]*aria-label="Collapse sidebar"[^>]*aria-controls="cw-nav cw-settings-nav"/);
  assert.ok(html.includes('<h1 tabindex="-1">Runtime setup</h1>'));

  context.screen = 'settings';
  const settingsHtml = renderApp(context);
  assert.match(settingsHtml, /<nav id="cw-settings-nav"[\s\S]*data-action="settings" aria-label="settings" title="Settings" aria-current="page"/);
});

test('offline run exposes checkpoint-bound recovery and only a terminal run can link a new attempt', () => {
  const { state, context } = fixture();
  state.selected.owner_online = false;
  state.selected.binding = null;
  state.selected.allowed_gates = [];
  state.selected.pending_decision = true;
  context.screen = 'recovery';
  let html = renderApp(context);
  assert.match(html, /data-action="recover-confirm"[^>]*>/);
  assert.doesNotMatch(html, /data-action="recover-confirm"[^>]*disabled/);
  assert.match(html, /does not erase that marker/);
  context.screen = 'detail';
  assert.doesNotMatch(renderApp(context), /data-action="reconcile"/);
  context.screen = 'recovery';
  state.selected.quarantined = true;
  html = renderApp(context);
  assert.match(html, /data-action="recover-confirm"[^>]*disabled/);
  context.screen = 'detail';
  assert.doesNotMatch(renderApp(context), /data-action="start-linked"/);
  state.selected.quarantined = false;
  state.selected.stage = 'TERMINAL';
  html = renderApp(context);
  assert.match(html, /data-action="start-linked"/);
  assert.doesNotMatch(html, /data-action="reconcile"/);
});

// Exercise the real state controller with an isolated native transport. Fixtures
// never enter the product bundle; no timing threshold is used for correctness.
async function stateHarness(sourcePath = new URL('../src/state.ts', import.meta.url)) {
  const { readFile } = await import('node:fs/promises');
  const { stripTypeScriptTypes } = await import('node:module');
  const key = `codewash-state-${crypto.randomUUID()}`;
  const dataUrl = source => `data:text/javascript;base64,${Buffer.from(source).toString('base64')}`;
  class BridgeError extends Error {
    constructor(code, message) { super(message); this.code = code; }
  }
  const h = { calls: [], active: 0, peak: 0, overrides: {}, progress: null, BridgeError,
    preferences: { schema_version: 'codewash.preferences/0.1.0', theme: 'dark', sidebar_collapsed: false },
    history: [], run: fixture().state.selected, plan: fixture().state.plan };
  const invoke = async (kind, payload) => {
    h.calls.push(kind); h.active++; h.peak = Math.max(h.peak, h.active);
    try {
      await Promise.resolve();
      if (h.overrides[kind]) return await h.overrides[kind](payload);
      switch (kind) {
        case 'owner_status': return { running: false, status: 'IDLE' };
        case 'get_preferences': return h.preferences;
        case 'set_preferences': return (h.preferences = payload);
        case 'READ_READINESS': return { kind: 'READINESS', view: {
          qualification: 'NOT_INSTALLED', installed_runner_profile: null, model_profiles: [], limitations: [],
        } };
        case 'READ_HISTORY': return { kind: 'HISTORY', items: h.history };
        case 'READ_POLICIES': return { kind: 'POLICIES', policies: [] };
        case 'READ_RUN': return { kind: 'RUN', view: { ...h.run, run_id: payload.run_id } };
        case 'READ_PLAN': return { kind: 'PLAN', view: h.plan };
        default: throw Error(`Unexpected test command: ${kind}`);
      }
    } finally { h.active--; }
  };
  h.bridge = {
    ownerStatus: () => invoke('owner_status'), getPreferences: () => invoke('get_preferences'),
    setPreferences: value => invoke('set_preferences', value),
    start: value => invoke('start', value), setup: value => invoke('setup', value),
  };
  h.request = operation => invoke(operation.kind, operation);
  h.listen = async (event, listener) => {
    assert.equal(event, 'owner-progress'); h.progress = listener; return () => {};
  };
  globalThis[key] = h;
  try {
    const transport = dataUrl(`const h = globalThis[${JSON.stringify(key)}];
      export const { bridge, request, listen, BridgeError } = h;`);
    const source = stripTypeScriptTypes(await readFile(sourcePath, 'utf8'))
      .replace("from '@tauri-apps/api/event'", `from '${transport}'`)
      .replace("from './bridge'", `from '${transport}'`);
    h.state = await import(dataUrl(source));
  } finally { delete globalThis[key]; }
  await h.state.initialize();
  h.calls = []; h.peak = 0;
  return h;
}

function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
async function settleUntil(predicate) {
  for (let i = 0; i < 100; i++) {
    if (predicate()) return;
    await new Promise(resolve => setImmediate(resolve));
  }
  assert.ok(predicate(), 'controller did not settle');
}
async function progressBurst(h) {
  const hold = deferred();
  h.overrides.READ_READINESS = () => hold.promise;
  const first = h.state.refresh();
  await settleUntil(() => h.calls.length === 5);
  for (let i = 0; i < 100; i++) h.progress();
  const queued = h.calls.length;
  hold.resolve({ kind: 'READINESS', view: { qualification: 'NOT_INSTALLED', model_profiles: [] } });
  await first;
  await settleUntil(() => !h.active && !h.state.snapshot().loading);
  return { queued, total: h.calls.length, peak: h.peak };
}

test('100 progress hints share one in-flight snapshot and one fresh trailing read', async t => {
  const h = await stateHarness();
  let publications = 0;
  const stop = h.state.subscribe(() => publications++);
  publications = 0;
  const measured = await progressBurst(h);
  stop();
  assert.deepEqual(measured, { queued: 5, total: 10, peak: 5 });
  assert.equal(publications, 2);
  assert.equal(h.state.snapshot().error, null);
  const evidence = { scenario: '100 hints during a held metadata read', current: measured, publications };
  if (process.env.CODEWASH_UI_BASELINE_STATE) {
    evidence.baseline = await progressBurst(await stateHarness(process.env.CODEWASH_UI_BASELINE_STATE));
  }
  t.diagnostic(`CODEWASH_UI_QUEUE ${JSON.stringify(evidence)}`);
});

test('failed read drains its siblings, clears gates, and a later refresh can recover', async () => {
  const h = await stateHarness();
  h.history = [h.run];
  await h.state.refresh();
  assert.ok(h.state.snapshot().selected);
  h.calls = [];
  const hold = deferred();
  h.overrides.owner_status = () => Promise.reject(Error('owner read failed'));
  h.overrides.READ_READINESS = () => hold.promise;
  const first = h.state.refresh();
  await settleUntil(() => h.calls.length === 5);
  const second = h.state.refresh();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(h.calls.length, 5, 'failure must not leave slow native reads behind');
  hold.resolve({ kind: 'READINESS', view: {} });
  await Promise.all([first, second]);
  assert.equal(h.state.snapshot().error, 'owner read failed');
  assert.equal(h.state.snapshot().selected, null);
  assert.equal(h.state.snapshot().plan, null);
  assert.equal(h.state.snapshot().loading, false);
  delete h.overrides.owner_status;
  delete h.overrides.READ_READINESS;
  await h.state.refresh();
  assert.equal(h.state.snapshot().error, null);
  assert.equal(h.state.snapshot().selected.run_id, runId);
});

test('selection supersedes a slow old run without publishing its stale binding', async () => {
  const h = await stateHarness();
  const newer = '22222222-2222-4222-8222-222222222222';
  h.history = [h.run, { ...h.run, run_id: newer }];
  await h.state.refresh();
  const hold = deferred();
  let started = false;
  h.overrides.READ_RUN = operation => {
    if (operation.run_id === runId) { started = true; return hold.promise; }
    return { kind: 'RUN', view: { ...h.run, run_id: newer } };
  };
  const seen = [];
  const stop = h.state.subscribe(s => { if (!s.loading) seen.push(s.selected?.run_id); });
  seen.length = 0;
  const first = h.state.refresh();
  await settleUntil(() => started);
  const next = h.state.selectRun(newer);
  hold.resolve({ kind: 'RUN', view: { ...h.run, source_label: 'superseded' } });
  await Promise.all([first, next]);
  stop();
  assert.deepEqual(seen, [newer]);
  assert.equal(h.state.snapshot().selected.run_id, newer);
});

test('progress during a decision is deferred and duplicate actions never resend it', async () => {
  const h = await stateHarness();
  h.history = [h.run];
  await h.state.refresh();
  h.calls = [];
  const hold = deferred();
  h.overrides.DECIDE = () => hold.promise;
  const first = h.state.decide(runId, h.run.binding, { kind: 'APPROVE_CHANGE' });
  for (let i = 0; i < 100; i++) h.progress();
  await h.state.decide(runId, h.run.binding, { kind: 'APPROVE_CHANGE' });
  assert.deepEqual(h.calls, ['DECIDE']);
  assert.equal(canDecide(h.state.snapshot(), 'CHANGE'), false);
  hold.resolve({ kind: 'DECISION', status: 'COMMITTED', view: h.run });
  await first;
  assert.equal(h.calls.filter(kind => kind === 'DECIDE').length, 1);
  assert.equal(h.calls.filter(kind => kind === 'READ_HISTORY').length, 1);
  assert.equal(h.state.snapshot().busy, false);
});

test('progress after an action refresh gets a final read before reopening gates', async () => {
  const h = await stateHarness();
  h.history = [h.run];
  await h.state.refresh();
  h.overrides.DECIDE = () => ({ kind: 'DECISION', status: 'COMMITTED', view: h.run });
  const hold = deferred();
  let reads = 0;
  h.overrides.READ_RUN = () => {
    reads++;
    return reads === 1 ? hold.promise : { kind: 'RUN', view: { ...h.run, pending_decision: true } };
  };
  const action = h.state.decide(runId, h.run.binding, { kind: 'APPROVE_CHANGE' });
  await settleUntil(() => reads === 1);
  h.progress();
  hold.resolve({ kind: 'RUN', view: h.run });
  await action;
  assert.equal(canDecide(h.state.snapshot(), 'CHANGE'), false);
  await settleUntil(() => !h.state.snapshot().loading);
  assert.equal(reads, 2);
  assert.equal(h.state.snapshot().reconciliationNeeded, true);
});

test('state notifications coalesce into one frame and IPC starts before a DOM rebuild', async () => {
  const { readFile } = await import('node:fs/promises');
  const { stripTypeScriptTypes } = await import('node:module');
  const { escape } = await import('../src/screens.ts');
  const key = `codewash-render-${crypto.randomUUID()}`;
  const dataUrl = source => `data:text/javascript;base64,${Buffer.from(source).toString('base64')}`;
  const saved = new Map();
  const install = (name, value) => {
    saved.set(name, Object.getOwnPropertyDescriptor(globalThis, name));
    Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  };
  const frames = new Map(), events = new Map(), order = [];
  let nextFrame = 0, subscriber;
  const { state } = fixture();
  state.history = [];
  let renders = 0;
  class Element {
    dataset = {};
    addEventListener(name, handler) { events.set(name, handler); }
    querySelector() { return null; }
    querySelectorAll() { return []; }
    contains() { return true; }
    focus() {}
  }
  class Button extends Element {
    disabled = false;
    closest() { return this; }
  }
  const root = new Element(), shell = new Element(), dialog = new Element();
  dialog.open = false;
  dialog.showModal = () => { dialog.open = true; };
  root.querySelector = selector => selector === '#cw-shell' ? shell : dialog;
  const h = {
    blankDraft, canDecide, escape, landing,
    renderApp: context => { renders++; order.push('render'); return renderApp(context); },
    snapshot: () => ({ ...state }),
    subscribe: listener => { subscriber = listener; listener(state); return () => {}; },
    initialize: async () => {},
    setTheme: async theme => {
      state.busy = true; subscriber(state);
      order.push('ipc');
      state.preferences = { ...state.preferences, theme };
      state.busy = false; subscriber(state);
    },
  };
  for (const name of ['createPolicy', 'decide', 'reconcile', 'recoverRun', 'refresh',
    'runSetup', 'selectRun', 'startWash', 'toggleSidebar', 'verifyBundle']) {
    h[name] = async () => { throw Error(`Unexpected controller effect: ${name}`); };
  }
  const transport = dataUrl(`const h = globalThis[${JSON.stringify(key)}];
    export const { ${Object.keys(h).join(', ')} } = h;`);
  try {
    install('document', { querySelector: () => root, activeElement: null });
    install('HTMLElement', Element); install('HTMLButtonElement', Button);
    for (const name of ['HTMLInputElement', 'HTMLTextAreaElement', 'HTMLSelectElement']) install(name, class {});
    install('matchMedia', () => ({ matches: true, addEventListener() {} }));
    install('requestAnimationFrame', callback => { frames.set(++nextFrame, callback); return nextFrame; });
    install('cancelAnimationFrame', id => frames.delete(id));
    globalThis[key] = h;
    const source = stripTypeScriptTypes(await readFile(new URL('../src/main.ts', import.meta.url), 'utf8'))
      .replace("import './styles.css';", '')
      .replace("from './screens'", `from '${transport}'`)
      .replace("from './state'", `from '${transport}'`);
    await import(dataUrl(source));
    for (let i = 0; i < 100; i++) subscriber(state);
    assert.equal(renders, 0);
    assert.equal(frames.size, 1);
    const button = new Button(); button.dataset.themeChoice = 'light';
    events.get('click')({ target: button });
    assert.deepEqual(order, ['ipc']);
    assert.equal(frames.size, 1);
    const [id, callback] = [...frames][0]; frames.delete(id); callback();
    assert.equal(renders, 1);
    assert.equal(root.dataset.theme, 'light');
    // Navigation renders immediately and cancels a scheduled stale frame.
    subscriber(state);
    button.dataset = { action: 'settings' };
    events.get('click')({ target: button });
    assert.equal(renders, 2);
    assert.equal(frames.size, 0);
    assert.match(shell.innerHTML, /Preferences/);
    // A just-published binding may precede its scheduled frame. A click on
    // the old DOM must refresh the view, not open authority for unseen state.
    state.selected = { ...state.selected, binding: { ...state.selected.binding,
      checkpoint: { sequence: '2', event_hash: digest('f') } },
      checkpoint: { sequence: '2', event_hash: digest('f') } };
    subscriber(state);
    button.dataset = { action: 'approve-plan' };
    events.get('click')({ target: button });
    assert.equal(dialog.open, false);
    assert.equal(renders, 3);
    assert.equal(frames.size, 0);
  } finally {
    delete globalThis[key];
    for (const [name, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else delete globalThis[name];
    }
  }
});

test('uncertain native decisions require reconciliation and are never replayed automatically', async () => {
  const h = await stateHarness();
  h.history = [h.run];
  await h.state.refresh();
  h.calls = [];
  h.overrides.DECIDE = () => { throw new h.BridgeError('EFFECT_UNCERTAIN', 'Inspect retained state'); };
  await h.state.decide(runId, h.run.binding, { kind: 'APPROVE_CHANGE' });
  assert.deepEqual(h.calls, ['DECIDE']);
  assert.equal(h.state.snapshot().reconciliationNeeded, true);
  assert.equal(canDecide(h.state.snapshot(), 'CHANGE'), false);
  assert.equal(h.state.snapshot().error, 'Inspect retained state');
});
