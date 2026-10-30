// F160: Live native projections and explicit gate actions. Progress is only a refresh hint.
import { listen } from '@tauri-apps/api/event';
import { bridge, BridgeError, request, type Binding, type Candidate, type Checkpoint, type Decision,
  type CleanupAction, type HistoryItem, type OwnerStatus, type Plan, type Policy, type Preferences, type Readiness, type RunView,
  type SetupReport, type SetupRequest, type Verification } from './bridge';

export type Snapshot = {
  owner: OwnerStatus | null;
  readiness: Readiness | null;
  policies: Policy[];
  history: HistoryItem[];
  selected: RunView | null;
  plan: Plan | null;
  candidate: Candidate | null;
  verification: Verification | null;
  verificationPath: string | null;
  preferences: Preferences | null;
  loading: boolean;
  busy: boolean;
  error: string | null;
  notice: string | null;
  reconciliationNeeded: boolean;
  setupResult: SetupReport | null;
};
const current: Snapshot = {
  owner: null, readiness: null, policies: [], history: [], selected: null, plan: null, candidate: null,
  verification: null, verificationPath: null, preferences: null, loading: true,
  busy: false, error: null, notice: null, reconciliationNeeded: false, setupResult: null,
};
const subscribers = new Set<(value: Snapshot) => void>();
let generation = 0;
let selectedRunId: string | null = null;
let refreshTask: Promise<void> | null = null;
let refreshAgain = false;
let progressPending = false;

function publish(): void { for (const subscriber of subscribers) subscriber({ ...current }); }
export function snapshot(): Snapshot { return { ...current }; }
export function subscribe(listener: (value: Snapshot) => void): () => void {
  subscribers.add(listener); listener(snapshot()); return () => subscribers.delete(listener);
}
function message(error: unknown): string {
  return error instanceof Error ? error.message : typeof error === 'string' ? error : 'Native state is unavailable';
}
async function optional<T>(read: () => Promise<T>): Promise<T | null> {
  try { return await read(); }
  catch (error) {
    if (error instanceof BridgeError && error.code === 'BLOCKED') return null;
    throw error;
  }
}
function fulfilled<T>(result: PromiseSettledResult<T>): T {
  if (result.status === 'rejected') throw result.reason;
  return result.value;
}
async function readSnapshot(mine: number): Promise<void> {
  try {
    // Drain every already-issued read even on failure before starting another
    // pass. Promise.all would leave slow requests behind after an early error.
    const results = await Promise.allSettled([
      bridge.ownerStatus(), request({ kind: 'READ_READINESS' }),
      request({ kind: 'READ_HISTORY' }), bridge.getPreferences(), request({ kind: 'READ_POLICIES' }),
    ]);
    if (mine !== generation) return;
    const owner = fulfilled(results[0]), readiness = fulfilled(results[1]);
    const history = fulfilled(results[2]), preferences = fulfilled(results[3]);
    const policies = fulfilled(results[4]);
    if (readiness.kind !== 'READINESS' || history.kind !== 'HISTORY' || policies.kind !== 'POLICIES') {
      throw Error('Unexpected native view');
    }
    const active = history.items.find(item => item.stage !== 'TERMINAL');
    const chosen = history.items.find(item => item.run_id === selectedRunId) ?? active ?? history.items.at(-1);
    let selected: RunView | null = null;
    let plan: Plan | null = null;
    let candidate: Candidate | null = null;
    if (chosen) {
      const data = await request({ kind: 'READ_RUN', run_id: chosen.run_id });
      if (mine !== generation) return;
      if (data.kind !== 'RUN') throw Error('Unexpected run view');
      selected = data.view;
      const planData = await optional(() => request({ kind: 'READ_PLAN', run_id: chosen.run_id }));
      if (mine !== generation) return;
      if (planData && planData.kind !== 'PLAN') throw Error('Unexpected plan view');
      // Before application, the active artifact is still the input; asking for a
      // candidate then would incorrectly treat a valid plan stage as corrupt.
      const candidateData = planData?.kind === 'PLAN' &&
        selected.active_artifact === planData.view.expected_output_artifact_hash
        ? await optional(() => request({ kind: 'READ_CANDIDATE', run_id: chosen.run_id })) : null;
      if (mine !== generation) return;
      if (candidateData && candidateData.kind !== 'CANDIDATE') throw Error('Unexpected candidate view');
      plan = planData?.view ?? null;
      candidate = candidateData?.view ?? null;
      selectedRunId = chosen.run_id;
    } else selectedRunId = null;
    Object.assign(current, { owner, readiness: readiness.view, policies: policies.policies, history: history.items,
      preferences, selected, plan, candidate, error: null,
      reconciliationNeeded: selected?.pending_decision ?? false });
  } catch (error) {
    if (mine !== generation) return;
    current.error = message(error);
    current.selected = null;
    current.plan = null;
    current.candidate = null;
  }
}
export function refresh(): Promise<void> {
  ++generation;
  refreshAgain = true;
  progressPending = false;
  if (refreshTask) return refreshTask;
  current.loading = true;
  // Coalesce requests before this microtask and keep at most one trailing pass
  // while native reads are in flight. Superseded snapshots never open a gate.
  refreshTask = Promise.resolve().then(async () => {
    try {
      do {
        refreshAgain = false;
        await readSnapshot(generation);
      } while (refreshAgain);
    } finally {
      refreshTask = null;
      current.loading = false;
      publish();
    }
  });
  publish();
  return refreshTask;
}
function progress(): void {
  if (current.busy) {
    ++generation;
    progressPending = true;
    return;
  }
  void refresh();
}
export async function selectRun(runId: string): Promise<void> {
  if (!current.history.some(item => item.run_id === runId)) throw Error('Run is not in verified history');
  selectedRunId = runId;
  current.verification = null;
  current.verificationPath = null;
  current.reconciliationNeeded = false;
  await refresh();
}
async function action(fn: () => Promise<void>): Promise<void> {
  if (current.busy) return;
  ++generation;
  current.busy = true; current.error = null; current.notice = null; publish();
  try { await fn(); }
  catch (error) {
    current.error = message(error);
    if (error instanceof BridgeError && ['PENDING', 'EFFECT_UNCERTAIN'].includes(error.code)) {
      current.reconciliationNeeded = true;
    }
  }
  finally {
    current.busy = false;
    if (progressPending) void refresh();
    else publish();
  }
}
export async function startWash(startRequest: Parameters<typeof bridge.start>[0]): Promise<void> {
  await action(async () => {
    if (!current.policies.some(policy => policy.policy_id === startRequest.policy)) {
      throw Error('Choose a policy from the verified local catalog.');
    }
    await bridge.start(startRequest);
    selectedRunId = null;
    current.verification = null;
    current.verificationPath = null;
    await refresh();
    current.notice = 'Owner started. Review the current run before authorizing execution.';
  });
}
export async function createPolicy(requestData: {
  from: string; name: string; model_profile: string | null;
  marker_action: CleanupAction; metadata_action: CleanupAction;
}): Promise<void> {
  await action(async () => {
    const result = await request({ kind: 'CREATE_POLICY', ...requestData });
    if (result.kind !== 'POLICIES' || !result.policies.some(policy => policy.policy_id === requestData.name)) {
      throw Error('Native policy derivation did not return the new policy.');
    }
    current.policies = result.policies;
    await refresh();
    current.notice = `Created immutable policy ${requestData.name}. Existing policies and runs keep their recorded bindings.`;
  });
}
export async function decide(runId: string, binding: Binding, decision: Decision): Promise<void> {
  await action(async () => {
    if (!current.selected || current.selected.run_id !== runId || !current.selected.binding ||
        JSON.stringify(current.selected.binding) !== JSON.stringify(binding)) {
      throw Error('Decision view changed. Refresh the run before deciding.');
    }
    const result = await request({ kind: 'DECIDE', run_id: runId, binding, decision });
    if (result.kind !== 'DECISION') throw Error('Unexpected native decision result');
    const pending = result.status === 'PENDING';
    await refresh();
    current.reconciliationNeeded = pending;
    current.notice = pending
      ? 'Decision is pending. Use Reconcile decision before any new decision.'
      : 'Decision recorded. Review the refreshed run and evidence.';
  });
}
export async function reconcile(runId: string): Promise<void> {
  await action(async () => {
    const result = await request({ kind: 'RECONCILE', run_id: runId });
    if (result.kind !== 'DECISION') throw Error('Unexpected reconciliation result');
    await refresh();
    current.reconciliationNeeded = result.status === 'PENDING';
    current.notice = result.status === 'PENDING' ? 'The decision is still pending.' : 'Decision reconciled.';
  });
}
export async function recoverRun(runId: string, checkpoint: Checkpoint): Promise<void> {
  await action(async () => {
    if (!current.selected || current.selected.run_id !== runId ||
        current.selected.checkpoint?.sequence !== checkpoint.sequence ||
        current.selected.checkpoint.event_hash !== checkpoint.event_hash ||
        current.selected.owner_online || current.selected.stage === 'TERMINAL' ||
        current.selected.quarantined) {
      throw Error('Recovery view changed. Refresh the retained run first.');
    }
    const result = await request({ kind: 'RECOVER', run_id: runId, checkpoint });
    if (result.kind !== 'RUN' || result.view.stage !== 'TERMINAL') {
      throw Error('Recovery did not return a terminal run');
    }
    await refresh();
    current.notice = 'Recovery verified and closed the old run. No work was resumed. A new linked attempt needs fresh authority.';
  });
}
export async function runSetup(setupRequest: SetupRequest): Promise<void> {
  await action(async () => {
    current.setupResult = null;
    const result = await bridge.setup(setupRequest);
    current.setupResult = result;
    await refresh();
    current.notice = result.success
      ? 'Profile action completed. Readiness and workflow qualification remain separate.'
      : 'Profile action did not complete. Review the measured result before retrying.';
  });
}
export async function verifyBundle(path: string): Promise<void> {
  await action(async () => {
    // A new attempt must not leave another bundle's success visible on failure.
    current.verification = null;
    current.verificationPath = null;
    publish();
    const result = await request({ kind: 'VERIFY_BUNDLE', path });
    if (result.kind !== 'VERIFICATION') throw Error('Unexpected verification result');
    current.verification = result.view;
    current.verificationPath = path;
    current.notice = 'Verification result is from the selected on-disk bundle.';
  });
}
export async function setTheme(theme: Preferences['theme']): Promise<void> {
  if (!current.preferences) return;
  await action(async () => {
    current.preferences = await bridge.setPreferences({ ...current.preferences!, theme });
    current.notice = 'Appearance saved on this device.';
  });
}
export async function toggleSidebar(): Promise<void> {
  if (!current.preferences) return;
  await action(async () => {
    current.preferences = await bridge.setPreferences({ ...current.preferences!,
      sidebar_collapsed: !current.preferences!.sidebar_collapsed });
  });
}
export async function initialize(): Promise<void> {
  await listen('owner-progress', progress);
  await refresh();
}
