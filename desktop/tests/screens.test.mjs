// F179: Screen trust checks for escaped evidence and decision visibility.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { blankDraft, renderApp } from '../src/screens.ts';

const digest = char => `sha256:${char.repeat(64)}`;
const runId = '11111111-1111-4111-8111-111111111111';
const reference = char => ({ record_id: runId, record_hash: digest(char) });

function fixture() {
  const run = {
    run_id: runId, mode: 'WASH', stage: 'AWAITING_AUTHORIZATION', outcome: null,
    source_label: '<img src=x onerror=alert(1)>', policy_ref: reference('a'),
    predecessor_run_id: null, checkpoint: { sequence: '1', event_hash: digest('b') },
    active_artifact: digest('c'), owner_online: true, quarantined: false,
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
      withheld_reason: null }], model_call_refs: [], limitations: [],
  };
  const state = {
    owner: { running: true, status: 'RUNNING' }, readiness: null, history: [],
    selected: run, plan, candidate: null, verification: null, verificationPath: null,
    preferences: { theme: 'dark', sidebar_collapsed: false }, loading: false,
    busy: false, error: null, notice: null, reconciliationNeeded: false,
  };
  return { state, context: { screen: 'plan', state, draft: { ...blankDraft },
    proposalIndex: 0, historyQuery: '', historyFilter: 'all' } };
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
