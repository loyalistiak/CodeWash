// F179: Screen trust checks for escaped evidence and decision visibility.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { blankDraft, landing, renderApp } from '../src/screens.ts';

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
      checkpoint: null, artifact_hash: digest('c'), plan_ref: reference('d'), review_ref: null },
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
