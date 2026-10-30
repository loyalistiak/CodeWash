// F158: Native desktop controller. Every effect goes through the verified Rust bridge.
import './styles.css';
import type { Binding, Decision, Gate, RunView, SetupRequest } from './bridge';
import { blankDraft, canDecide, escape, landing, renderApp, type Draft, type Screen } from './screens';
import { createPolicy as derivePolicy, decide, initialize, reconcile, recoverRun, refresh, runSetup, selectRun, setTheme,
  snapshot, startWash, subscribe, toggleSidebar, verifyBundle } from './state';

const root = document.querySelector<HTMLElement>('#codewash-preview');
if (!root) throw Error('CodeWash root is missing');
const mount: HTMLElement = root;
root.innerHTML = '<div id="cw-shell"></div><dialog class="cw-modal" id="cw-dialog" aria-labelledby="cw-dialog-title"></dialog>';
const shell = root.querySelector<HTMLElement>('#cw-shell')!;
const dialog = root.querySelector<HTMLDialogElement>('#cw-dialog')!;
const prefersDark = matchMedia('(prefers-color-scheme: dark)');
const draft: Draft = { ...blankDraft };
let screen: Screen = 'runs';
let proposalIndex = 0;
let preservedProposalIds = new Set<string>();
let preservedPlanRef: string | null = null;
let historyQuery = '';
let historyFilter: 'all' | 'active' | 'terminal' = 'all';
let formError: string | null = null;
let confirmation: (() => Promise<void>) | null = null;
let dialogOpener: HTMLElement | null = null;
let initialScreenChosen = false;
let renderFrame: number | null = null;
let displayedBinding: string | null = null;
let pendingButtonFocus: { key: 'action' | 'themeChoice' | 'confirm' | 'proposal' | 'run'; value: string } | null = null;
const draftKeys = new Set<keyof Draft>(Object.keys(draft) as (keyof Draft)[]);

function render(): void {
  if (renderFrame !== null) {
    cancelAnimationFrame(renderFrame);
    renderFrame = null;
  }
  const s = snapshot();
  const currentPlanRef = s.plan?.plan_ref.record_hash ?? null;
  if (currentPlanRef !== preservedPlanRef) {
    // Proposal identities belong to one immutable plan. Never carry a local
    // selection across a refreshed, narrowed, or different plan.
    preservedProposalIds = new Set<string>();
    preservedPlanRef = currentPlanRef;
  }
  const theme = s.preferences?.theme ?? 'system';
  mount.dataset.theme = theme === 'system' ? (prefersDark.matches ? 'dark' : 'light') : theme;
  mount.dataset.sidebarCollapsed = String(s.preferences?.sidebar_collapsed ?? false);
  const focused = document.activeElement;
  const focusedButton = focused instanceof HTMLButtonElement && shell.contains(focused) ? focused : null;
  const buttonFocusKey = focusedButton
    ? (['action', 'themeChoice', 'confirm', 'proposal', 'run'] as const)
      .find(key => focusedButton.dataset[key] !== undefined)
    : undefined;
  if (focusedButton && buttonFocusKey) {
    pendingButtonFocus = { key: buttonFocusKey, value: focusedButton.dataset[buttonFocusKey]! };
  }
  const focusId = focused instanceof HTMLInputElement || focused instanceof HTMLTextAreaElement || focused instanceof HTMLSelectElement
    ? focused.id : null;
  const selection: [number | null, number | null] | null = focused instanceof HTMLInputElement || focused instanceof HTMLTextAreaElement
    ? [focused.selectionStart, focused.selectionEnd] : null;
  const preservationFocus = focused instanceof HTMLInputElement && focused.dataset.preserveProposal !== undefined
    ? focused.dataset.preserveProposal : null;
  const mainScroll = shell.querySelector('.cw-work')?.scrollTop ?? 0;
  shell.innerHTML = renderApp({ screen, state: s, draft, proposalIndex, preservedProposalIds, historyQuery, historyFilter });
  displayedBinding = s.selected?.binding ? JSON.stringify(s.selected.binding) : null;
  if (formError) shell.querySelector('#cw-main')?.insertAdjacentHTML('afterbegin',
    `<div class="cw-callout cw-error" role="alert"><p>${escape(formError)}</p></div>`);
  if (focusId) {
    const next = shell.querySelector<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(`#${focusId}`);
    if (next) {
      next.focus({ preventScroll: true });
      if (selection && selection[0] !== null && selection[1] !== null && next instanceof HTMLInputElement && next.type !== 'search') {
        next.setSelectionRange(selection[0], selection[1]);
      }
      if (selection && selection[0] !== null && selection[1] !== null && next instanceof HTMLTextAreaElement) {
        next.setSelectionRange(selection[0], selection[1]);
      }
    }
  }
  if (preservationFocus) {
    const next = Array.from(shell.querySelectorAll<HTMLInputElement>('input[data-preserve-proposal]'))
      .find(input => input.dataset.preserveProposal === preservationFocus);
    next?.focus({ preventScroll: true });
  }
  if (pendingButtonFocus) {
    const next = Array.from(shell.querySelectorAll<HTMLButtonElement>('button'))
      .find(button => button.dataset[pendingButtonFocus!.key] === pendingButtonFocus!.value);
    if (!next) {
      pendingButtonFocus = null;
      shell.querySelector<HTMLElement>('.cw-heading h1')?.focus({ preventScroll: true });
    }
    else if (!next.disabled) {
      next.focus({ preventScroll: true });
      pendingButtonFocus = null;
    }
  }
  const work = shell.querySelector('.cw-work');
  if (work) work.scrollTop = mainScroll;
}

function requestRender(): void {
  if (renderFrame !== null) return;
  renderFrame = requestAnimationFrame(() => {
    renderFrame = null;
    render();
  });
}

function go(destination: Screen): void { screen = destination; formError = null; proposalIndex = 0; render(); }
function fail(message: string): void { formError = message; render(); }
function lines(value: string): string[] { return value.split(/\r?\n/).map(item => item.trim()).filter(Boolean); }
function absolute(path: string): boolean { return path.startsWith('/') && path.trim() !== '/'; }
function confirm(title: string, description: string, details: [string, string][], label: string,
  execute: () => Promise<void>): void {
  confirmation = execute;
  dialogOpener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  dialog.innerHTML = `<span class="cw-caps">EXPLICIT LOCAL DECISION</span><h2 id="cw-dialog-title">${escape(title)}</h2>
    <p>${escape(description)}</p><dl class="cw-summary">${details.map(([name, value]) =>
      `<div><dt>${escape(name)}</dt><dd>${escape(value)}</dd></div>`).join('')}</dl>
    <div class="cw-actions"><button type="button" class="cw-button" data-confirm="back">Back</button>
    <button type="button" class="cw-button cw-primary" data-confirm="submit">${escape(label)}</button></div>`;
  dialog.showModal();
}

function bound(gate: Gate): { run: RunView; binding: Binding } | null {
  const s = snapshot();
  const run = s.selected;
  if (!run?.binding || JSON.stringify(run.binding) !== displayedBinding || !canDecide(s, gate)) {
    fail('The current run has no verified binding for this decision. Refresh it first.');
    return null;
  }
  return { run, binding: structuredClone(run.binding) };
}

function gateDetails(run: RunView, binding: Binding): [string, string][] {
  return [ ['RUN', run.run_id], ['STAGE', binding.stage],
    ['POLICY', binding.policy_ref.record_hash],
    ['CHECKPOINT', binding.checkpoint?.event_hash ?? 'Not recorded'],
    ['ARTIFACT', binding.artifact_hash ?? 'Not recorded'],
    ['PLAN', binding.plan_ref?.record_hash ?? 'Not recorded'],
    ['REVIEW', binding.review_ref?.record_hash ?? 'Not recorded'] ];
}

function gate(gateName: Gate, decision: Decision, title: string, description: string,
  extra: [string, string][] = [], destination: Screen = 'monitor'): void {
  const v = bound(gateName);
  if (!v) return;
  confirm(title, description, [...gateDetails(v.run, v.binding), ...extra], title, async () => {
    await decide(v.run.run_id, v.binding, decision);
    // The monitor exposes pending reconciliation and terminal failures too.
    go(destination);
  });
}

async function interact(action: string): Promise<void> {
  const s = snapshot();
  if (s.busy) return;
  if (['wash', 'policies', 'runs', 'setup', 'settings', 'monitor', 'detail', 'verify', 'recovery'].includes(action)) {
    go(action as Screen); return;
  }
  if (action === 'toggle-sidebar') { await toggleSidebar(); return; }
  if (action === 'refresh') { await refresh(); return; }
  if (action === 'clear-link') { draft.predecessor = ''; render(); return; }
  if (action === 'start-linked') {
    const run = s.selected;
    if (!run || run.stage !== 'TERMINAL' || run.quarantined) {
      fail('A verified terminal run is required for a linked attempt.'); return;
    }
    draft.predecessor = run.run_id;
    draft.source = '';
    draft.policy = '';
    go('wash');
    return;
  }
  if (action === 'create-policy') {
    const name = draft.policyName.trim();
    const base = s.policies.find(policy => policy.policy_id === draft.policyBase);
    if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(name) || name === 'approved-cleanup') {
      fail('Choose a new policy ID using letters, numbers, underscore or hyphen.'); return;
    }
    if (!base) { fail('Choose a registered base policy.'); return; }
    if (s.policies.some(policy => policy.policy_id === name)) { fail('That policy ID already exists. Policies are immutable.'); return; }
    const modelProfile = draft.policyModel === 'none' ? null : draft.policyModel;
    if (modelProfile && !s.readiness?.model_profiles.some(profile => profile.profile_id === modelProfile)) {
      fail('Choose a model profile from the installed local identity list.'); return;
    }
    const actions = new Set(['REMOVE', 'PRESERVE', 'HUMAN_REVIEW', 'BLOCK']);
    if (!actions.has(draft.markerAction) || !actions.has(draft.metadataAction)) {
      fail('Choose a supported registered cleanup action.'); return;
    }
    const policyRequest = { from: base.policy_id, name, model_profile: modelProfile,
      marker_action: draft.markerAction as 'REMOVE' | 'PRESERVE' | 'HUMAN_REVIEW' | 'BLOCK',
      metadata_action: draft.metadataAction as 'REMOVE' | 'PRESERVE' | 'HUMAN_REVIEW' | 'BLOCK' };
    confirm('Create immutable policy',
      'CodeWash will validate and save a new policy derived from the selected base. Existing policies and runs keep their exact recorded bindings.',
      [['NEW POLICY', name], ['BASE POLICY', base.policy_id], ['LOCAL MODEL', modelProfile ?? 'None'],
        ['OPTIONAL MARKERS', draft.markerAction], ['OPTIONAL METADATA', draft.metadataAction],
        ['ATTRIBUTION', 'Preserved by the policy and validation controls']],
      'Create policy', async () => {
        await derivePolicy(policyRequest);
        if (!snapshot().error) { draft.policy = name; draft.policyName = ''; go('policies'); }
      });
    return;
  }
  if (action.startsWith('setup-')) {
    const kind = action === 'setup-import' ? 'IMPORT' : action === 'setup-doctor' ? 'DOCTOR' :
      action === 'setup-qualify' ? 'QUALIFY' : null;
    if (!kind) return;
    const profile = draft.setupProfile.trim();
    const bundle = draft.setupBundle.trim();
    if (!/^[A-Za-z0-9._][A-Za-z0-9._-]{0,127}$/.test(profile)) {
      fail('Enter the exact local profile name.'); return;
    }
    if (kind === 'IMPORT' && !absolute(bundle)) {
      fail('Select an absolute local bundle directory.'); return;
    }
    if (s.owner?.running || s.history.some(item => item.stage !== 'TERMINAL')) {
      fail('Inspect or recover the active run before changing local setup.'); return;
    }
    const request: SetupRequest = { action: kind, profile, bundle: kind === 'IMPORT' ? bundle : null };
    if (kind === 'DOCTOR') { await runSetup(request); return; }
    confirm(kind === 'IMPORT' ? 'Import local bundle' : 'Measure profile qualification',
      kind === 'IMPORT' ? 'Install only the selected pinned local bundle. No download occurs.' :
        'Run measured checks for this exact installed profile. This does not certify a release.',
      [['PROFILE', profile], ...(kind === 'IMPORT' ? [['BUNDLE', bundle] as [string, string]] : [])],
      kind === 'IMPORT' ? 'Import local bundle' : 'Run qualification',
      async () => { await runSetup(request); });
    return;
  }
  if (action === 'recover-confirm') {
    const run = s.selected;
    if (!run || run.owner_online || run.stage === 'TERMINAL' || run.quarantined || !run.checkpoint) {
      fail('This run is not eligible for recovery. Refresh its verified state.'); return;
    }
    const checkpoint = structuredClone(run.checkpoint);
    confirm('Recover and close run',
      'Verify retained evidence and close this old run. Unknown effects remain uncertain; no step is replayed.',
      [['RUN', run.run_id], ['STAGE', run.stage], ['CHECKPOINT', checkpoint.event_hash],
        ['SEQUENCE', checkpoint.sequence], ['PENDING DECISION', run.pending_decision ? 'Retained' : 'None']],
      'Recover and close',
      async () => { await recoverRun(run.run_id, checkpoint); if (!snapshot().error) go('detail'); });
    return;
  }
  if (action === 'start') {
    const source = draft.source.trim(), policy = draft.policy.trim();
    if (!absolute(source)) { fail('Choose an absolute source directory.'); return; }
    if (!/^[A-Za-z0-9._][A-Za-z0-9._-]{0,127}$/.test(policy)) { fail('Enter a registered policy name.'); return; }
    const refactor = draft.refactor.trim();
    const targets = lines(draft.targets), contexts = lines(draft.contexts);
    if ((targets.length || contexts.length) && !refactor) { fail('Model target and context paths require a refactoring instruction.'); return; }
    const request = { source, policy, include: lines(draft.include), exclude: lines(draft.exclude),
      ...(refactor ? { refactor } : {}), targets, contexts,
      ...(draft.predecessor ? { predecessor: draft.predecessor } : {}) };
    confirm('Start pending wash', 'This creates a run with no execution grant. Authorize the recorded run separately.',
      [['SOURCE', source], ['POLICY', policy], ['PREDECESSOR', draft.predecessor || 'None'],
        ['INCLUDE', request.include.join(', ') || 'Default'],
        ['EXCLUDE', request.exclude.join(', ') || 'None'], ['MODEL INSTRUCTION', refactor || 'None']],
      'Start pending wash', async () => { await startWash(request); if (!snapshot().error) go('monitor'); });
    return;
  }
  if (action === 'authorize') {
    gate('RUN', { kind: 'AUTHORIZE_RUN' }, 'Authorize run',
      'Allow the owner to capture and analyze the recorded source under this policy. Changes still require a separate plan decision.');
    return;
  }
  if (action === 'plan' || action === 'review' || action === 'export') { go(action); return; }
  if (action === 'approve-plan') {
    if (!s.plan) { fail('No verified plan is available.'); return; }
    if (s.plan.proposals.some(p => p.before_utf8 === null || p.after_utf8 === null)) {
      fail('This screen cannot approve a plan with withheld replacement text.'); return;
    }
    gate('CHANGE', { kind: 'APPROVE_CHANGE' }, 'Approve complete plan',
      'Approve the whole recorded plan. Candidate validation follows; this is not candidate review.',
      [['PROPOSALS', String(s.plan.proposals.length)], ['EXPECTED OUTPUT', s.plan.expected_output_artifact_hash]]);
    return;
  }
  if (action === 'preserve-selected') {
    if (!s.plan || !s.plan.supports_selected_preservation) {
      fail('The current plan does not support selected source preservation. Refresh the verified plan.'); return;
    }
    const preserve = s.plan.proposals
      .filter(proposal => preservedProposalIds.has(proposal.proposal_id))
      .map(proposal => proposal.proposal_id);
    if (preserve.length === 0 || preserve.length >= s.plan.proposals.length) {
      fail('Select some, but not all, of the recorded source proposals to retain.'); return;
    }
    gate('CHANGE', { kind: 'PRESERVE_SELECTED', preserve }, 'Retain selected source and re-plan',
      'Record the selected source files as immutable review evidence, remove their proposed replacements, and return a narrower plan to a fresh CHANGE decision. No source file is modified by this decision.',
      [['RETAINED PROPOSALS', String(preserve.length)], ['ORIGINAL PROPOSALS', String(s.plan.proposals.length)],
        ['CURRENT PLAN', s.plan.plan_ref.record_hash]]);
    return;
  }
  if (['approve-candidate', 'rework', 'reject'].includes(action)) {
    if (!s.candidate) { fail('No validated candidate is available.'); return; }
    if (action === 'approve-candidate' && s.candidate.plan.proposals.some(p =>
      p.before_utf8 === null || p.after_utf8 === null)) {
      fail('This screen cannot approve a candidate with withheld replacement text.'); return;
    }
    const outcome = action === 'approve-candidate' ? 'APPROVE_EXPORT' : action === 'rework' ? 'REWORK' : 'REJECT';
    gate('REVIEW', { kind: 'REVIEW', decision: outcome },
      action === 'approve-candidate' ? 'Approve candidate' : action === 'rework' ? 'Request rework' : 'Reject candidate',
      'This decision binds the validated candidate and its recorded limitations.',
      [['CANDIDATE', s.candidate.candidate_artifact_hash], ['VALIDATION RECORDS', String(s.candidate.validation_refs.length)]]);
    return;
  }
  if (action === 'export-decision') {
    const destination = draft.destination.trim();
    if (!absolute(destination)) { fail('Choose a new absolute export destination.'); return; }
    if (!s.candidate?.review_ref) { fail('A recorded candidate review is required.'); return; }
    gate('EXPORT', { kind: 'EXPORT', destination }, 'Confirm export',
      'Publish the exact reviewed candidate and its evidence at this new destination.',
      [['DESTINATION', destination], ['CANDIDATE', s.candidate.candidate_artifact_hash]], 'monitor');
    return;
  }
  if (action === 'cancel') {
    gate('CANCEL', { kind: 'CANCEL' }, 'Cancel run', 'Close this live run without approving a change or export.');
    return;
  }
  if (action === 'reconcile') {
    if (!s.selected) { fail('Select a retained run to reconcile.'); return; }
    await reconcile(s.selected.run_id);
    return;
  }
  if (action === 'verify-bundle') {
    const path = draft.verifyPath.trim();
    if (!absolute(path)) { fail('Choose an absolute bundle directory.'); return; }
    await verifyBundle(path);
    return;
  }
}

root.addEventListener('input', event => {
  const target = event.target;
  if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) {
    if (draftKeys.has(target.id as keyof Draft)) draft[target.id as keyof Draft] = target.value;
    if (target.id === 'historyQuery') { historyQuery = target.value; render(); }
  }
});
root.addEventListener('change', event => {
  const target = event.target;
  if (target instanceof HTMLInputElement && target.dataset.preserveProposal !== undefined) {
    const proposalId = target.dataset.preserveProposal;
    if (proposalId) {
      if (target.checked) preservedProposalIds.add(proposalId);
      else preservedProposalIds.delete(proposalId);
      render();
    }
    return;
  }
  if (target instanceof HTMLSelectElement) {
    if (target.id === 'historyFilter') historyFilter = target.value as 'all' | 'active' | 'terminal';
    else if (draftKeys.has(target.id as keyof Draft)) draft[target.id as keyof Draft] = target.value;
    render();
  }
});
root.addEventListener('focusin', event => {
  if (!pendingButtonFocus) return;
  const target = event.target;
  if (!(target instanceof HTMLButtonElement) ||
      target.dataset[pendingButtonFocus.key] !== pendingButtonFocus.value) {
    pendingButtonFocus = null;
  }
});
root.addEventListener('click', event => {
  const button = (event.target as HTMLElement).closest<HTMLButtonElement>('button');
  if (!button || !root.contains(button) || button.disabled) return;
  if (button.dataset.confirm === 'back') { confirmation = null; dialog.close(); return; }
  if (button.dataset.confirm === 'submit') {
    const execute = confirmation;
    confirmation = null;
    button.disabled = true;
    void (async () => { try { if (execute) await execute(); }
      catch (error) { fail(error instanceof Error ? error.message : 'Native operation failed'); }
      finally { dialog.close(); } })();
    return;
  }
  if (button.dataset.themeChoice) { void setTheme(button.dataset.themeChoice as 'dark' | 'light' | 'system'); return; }
  if (button.dataset.proposal !== undefined) { proposalIndex = Number(button.dataset.proposal); render(); return; }
  if (button.dataset.run) {
    void selectRun(button.dataset.run).then(() => go('detail')).catch(error => fail(String(error)));
    return;
  }
  if (button.dataset.action) void interact(button.dataset.action).catch(error => fail(String(error)));
});
dialog.addEventListener('close', () => {
  confirmation = null;
  if (dialogOpener && shell.contains(dialogOpener)) dialogOpener.focus({ preventScroll: true });
  else shell.querySelector<HTMLElement>('.cw-heading h1')?.focus({ preventScroll: true });
  dialogOpener = null;
});
prefersDark.addEventListener('change', () => { if (snapshot().preferences?.theme === 'system') render(); });
subscribe(s => {
  if (!initialScreenChosen && !s.loading) {
    initialScreenChosen = true;
    // Readiness displays id@version; setup commands require the bare profile ID.
    draft.setupProfile = s.readiness?.installed_runner_profile?.split('@')[0] ?? '';
    screen = landing(s);
  }
  // State publication must not rebuild the DOM before the action's IPC starts.
  // A frame renders the latest snapshot; explicit navigation still renders now.
  requestRender();
});
void initialize().catch(error => fail(error instanceof Error ? error.message : 'Native initialization failed'));
