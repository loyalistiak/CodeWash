// F159: Versioned IPC client. A progress event cannot be used as an authority source.
import { invoke } from '@tauri-apps/api/core';

export const UI_VERSION = 'codewash.ui/0.2.0';
export type UiErrorCode = 'INVALID_REQUEST' | 'INVALID_EVIDENCE' | 'STALE_VIEW' | 'PENDING' |
  'EFFECT_UNCERTAIN' | 'OWNER_UNAVAILABLE' | 'BLOCKED' | 'RECOVERY_REQUIRED';
export type Gate = 'RUN' | 'CHANGE' | 'REVIEW' | 'EXPORT' | 'CANCEL' | 'REVOKE';
export type RecordRef = { record_id: string; record_hash: string };
export type Checkpoint = { sequence: string; event_hash: string };
export type Binding = {
  run_id: string; stage: string; policy_ref: RecordRef; checkpoint: Checkpoint | null;
  artifact_hash: string | null; plan_ref: RecordRef | null; review_ref: RecordRef | null;
};
export type RunView = {
  run_id: string; mode: string; stage: string; outcome: string | null;
  source_label: string; policy_ref: RecordRef; predecessor_run_id: string | null;
  checkpoint: Checkpoint | null; active_artifact: string | null; binding: Binding | null;
  allowed_gates: Gate[]; owner_online: boolean; quarantined: boolean;
  pending_decision: boolean;
};
export type HistoryItem = {
  run_id: string; mode: string; source_label: string; stage: string;
  outcome: string | null; checkpoint: Checkpoint; predecessor_run_id: string | null;
  quarantined: boolean;
};
export type Readiness = {
  installed_runner_profile: string | null; installed_model_count: number;
  model_profiles: ModelProfile[]; qualification: string; limitations: string[];
};
export type ModelProfile = {
  profile_id: string; profile_version: string; profile_digest: string;
  model_name: string; model_digest: string; tokenizer_digest: string;
};
export type ModelCall = {
  record_ref: RecordRef; serving_profile: string; model_name: string;
  model_revision: string | null; model_digest: string | null;
  identity_status: 'OBSERVED' | 'DECLARED' | 'UNKNOWN';
};
export type CleanupAction = 'PRESERVE' | 'REMOVE' | 'BLOCK' | 'HUMAN_REVIEW';
export type PolicyRule = { rule_id: string; category: string; action: string; reason_code: string };
export type Policy = {
  policy_id: string; configuration_digest: string; model_profile_id: string | null;
  model_name: string | null; automation_mode: string; rules: PolicyRule[];
  protected_paths: string[]; max_model_calls: string; max_context_tokens: string;
  max_changed_files: string;
};
export type Proposal = {
  proposal_id: string; action: string; path: string; before_hash: string; after_hash: string;
  finding_refs: RecordRef[]; before_utf8: string | null; after_utf8: string | null;
  withheld_reason: string | null;
};
export type Plan = {
  run_id: string; plan_ref: RecordRef; input_artifact_hash: string;
  expected_output_artifact_hash: string; policy_ref: RecordRef; proposals: Proposal[];
  model_call_refs: RecordRef[]; model_calls: ModelCall[];
  supports_selected_preservation: boolean; limitations: string[];
};
export type Candidate = {
  run_id: string; candidate_artifact_hash: string; plan: Plan;
  validation_refs: RecordRef[]; review_ref: RecordRef | null; limitations: string[];
};
export type Verification = {
  output_artifact_hash: string; manifest_ref: RecordRef; receipt_ref: RecordRef | null;
  checkpoint: Checkpoint; record_consistency: boolean; source_verified: boolean;
  receipt_verified: boolean; full_history_replayable: boolean; limitations: string[];
};
export type UiData =
  | { kind: 'RUN'; view: RunView }
  | { kind: 'HISTORY'; items: HistoryItem[] }
  | { kind: 'READINESS'; view: Readiness }
  | { kind: 'POLICIES'; policies: Policy[] }
  | { kind: 'PLAN'; view: Plan }
  | { kind: 'CANDIDATE'; view: Candidate }
  | { kind: 'VERIFICATION'; view: Verification }
  | { kind: 'DECISION'; status: 'COMMITTED' | 'PENDING'; view: RunView };
export type Operation =
  | { kind: 'READ_HISTORY' | 'READ_READINESS' }
  | { kind: 'READ_POLICIES' }
  | { kind: 'CREATE_POLICY'; from: string; name: string; model_profile: string | null;
      marker_action: CleanupAction; metadata_action: CleanupAction }
  | { kind: 'READ_RUN' | 'READ_PLAN' | 'READ_CANDIDATE' | 'RECONCILE'; run_id: string }
  | { kind: 'RECOVER'; run_id: string; checkpoint: Checkpoint }
  | { kind: 'VERIFY_BUNDLE'; path: string }
  | { kind: 'DECIDE'; run_id: string; binding: Binding; decision: Decision };
export type Decision =
  | { kind: 'AUTHORIZE_RUN' | 'APPROVE_CHANGE' | 'CANCEL' }
  | { kind: 'PRESERVE_SELECTED'; preserve: string[] }
  | { kind: 'REVIEW'; decision: 'APPROVE_EXPORT' | 'REWORK' | 'REJECT' }
  | { kind: 'EXPORT'; destination: string }
  | { kind: 'REVOKE'; grant: RecordRef };
export type OwnerStatus = { running: boolean; status: 'IDLE' | 'RUNNING' | 'STOPPED' | 'RECOVERY_REQUIRED' };
export type StartRequest = {
  source: string; policy: string; refactor?: string; include?: string[]; exclude?: string[];
  targets?: string[]; contexts?: string[]; predecessor?: string;
};
export type Preferences = {
  schema_version: 'codewash.preferences/0.1.0';
  theme: 'dark' | 'light' | 'system'; sidebar_collapsed: boolean;
};
export type SetupAction = 'IMPORT' | 'DOCTOR' | 'QUALIFY';
export type SetupReport = {
  action: SetupAction; profile: string; success: boolean; message: string; limitations: string[];
};
export type SetupRequest = { action: SetupAction; profile: string; bundle: string | null };

export class BridgeError extends Error {
  constructor(public readonly code: UiErrorCode, message: string) { super(message); }
}

function object(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new BridgeError('INVALID_EVIDENCE', 'Invalid native response');
  }
  return value as Record<string, unknown>;
}
function string(value: unknown): string {
  if (typeof value !== 'string') throw new BridgeError('INVALID_EVIDENCE', 'Invalid native string');
  return value;
}
const runId = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const digest = /^sha256:[0-9a-f]{64}$/;
function id(value: unknown): string {
  const result = string(value);
  if (!runId.test(result)) throw new BridgeError('INVALID_EVIDENCE', 'Invalid native run identity');
  return result;
}
function hash(value: unknown): string {
  const result = string(value);
  if (!digest.test(result)) throw new BridgeError('INVALID_EVIDENCE', 'Invalid native digest');
  return result;
}
function reference(value: unknown): RecordRef {
  const item = object(value);
  if (Object.keys(item).sort().join(',') !== 'record_hash,record_id') throw new BridgeError('INVALID_EVIDENCE', 'Invalid native reference');
  id(item.record_id); hash(item.record_hash);
  return item as RecordRef;
}
function checkpoint(value: unknown): Checkpoint {
  const item = object(value);
  if (Object.keys(item).sort().join(',') !== 'event_hash,sequence' || !/^[1-9][0-9]*$/.test(string(item.sequence))) {
    throw new BridgeError('INVALID_EVIDENCE', 'Invalid native checkpoint');
  }
  hash(item.event_hash);
  return item as Checkpoint;
}
function optional(value: unknown, decodeValue: (value: unknown) => unknown) {
  if (value !== null) decodeValue(value);
}
function run(value: unknown): RunView {
  const v = object(value);
  id(v.run_id);
  for (const name of ['mode', 'stage', 'source_label']) string(v[name]);
  reference(v.policy_ref);
  optional(v.predecessor_run_id, id);
  optional(v.checkpoint, checkpoint);
  optional(v.active_artifact, hash);
  if (typeof v.owner_online !== 'boolean' || typeof v.quarantined !== 'boolean' ||
      typeof v.pending_decision !== 'boolean' || !Array.isArray(v.allowed_gates)) {
    throw new BridgeError('INVALID_EVIDENCE', 'Invalid native run view');
  }
  if (v.binding !== null && v.binding !== undefined) {
    const binding = object(v.binding);
    id(binding.run_id); string(binding.stage);
    if (binding.run_id !== v.run_id || binding.stage !== v.stage || !('policy_ref' in binding) || !('checkpoint' in binding)) {
      throw new BridgeError('INVALID_EVIDENCE', 'Run binding differs from the visible run');
    }
    reference(binding.policy_ref);
    optional(binding.checkpoint, checkpoint);
    optional(binding.artifact_hash, hash);
    optional(binding.plan_ref, reference);
    optional(binding.review_ref, reference);
  }
  const gates = new Set<Gate>(['RUN', 'CHANGE', 'REVIEW', 'EXPORT', 'CANCEL', 'REVOKE']);
  if (v.allowed_gates.some((gate: unknown) => typeof gate !== 'string' || !gates.has(gate as Gate))) {
    throw new BridgeError('INVALID_EVIDENCE', 'Unknown native gate');
  }
  if (v.allowed_gates.length > 0 && (v.binding === null || v.owner_online !== true)) {
    throw new BridgeError('INVALID_EVIDENCE', 'Unbound native gate');
  }
  return v as RunView;
}

function plan(value: unknown): Plan {
  const v = object(value);
  id(v.run_id); reference(v.plan_ref); reference(v.policy_ref);
  hash(v.input_artifact_hash); hash(v.expected_output_artifact_hash);
  if (!Array.isArray(v.proposals) || !Array.isArray(v.model_call_refs) || !Array.isArray(v.model_calls) ||
      typeof v.supports_selected_preservation !== 'boolean' ||
      !Array.isArray(v.limitations) ||
      v.limitations.some((item: unknown) => typeof item !== 'string')) {
    throw new BridgeError('INVALID_EVIDENCE', 'Invalid plan projection');
  }
  for (const value of v.model_call_refs) reference(value);
  if (v.model_calls.length !== v.model_call_refs.length) {
    throw new BridgeError('INVALID_EVIDENCE', 'Model identity evidence is incomplete');
  }
  for (let i = 0; i < v.model_calls.length; i += 1) {
    const call = object(v.model_calls[i]);
    const ref = reference(call.record_ref);
    const expected = object(v.model_call_refs[i]);
    if (ref.record_id !== expected.record_id || ref.record_hash !== expected.record_hash) {
      throw new BridgeError('INVALID_EVIDENCE', 'Model identity is not bound to the plan');
    }
    string(call.serving_profile); string(call.model_name);
    optional(call.model_revision, string); optional(call.model_digest, hash);
    if (!['OBSERVED', 'DECLARED', 'UNKNOWN'].includes(string(call.identity_status))) {
      throw new BridgeError('INVALID_EVIDENCE', 'Unknown model identity status');
    }
  }
  for (const item of v.proposals) {
    const p = object(item);
    id(p.proposal_id); string(p.path); string(p.action); hash(p.before_hash); hash(p.after_hash);
    if (!Array.isArray(p.finding_refs)) throw new BridgeError('INVALID_EVIDENCE', 'Invalid proposal references');
    for (const value of p.finding_refs) reference(value);
    for (const key of ['before_utf8', 'after_utf8', 'withheld_reason']) {
      if (p[key] !== null) string(p[key]);
    }
  }
  return v as Plan;
}

function candidate(value: unknown): Candidate {
  const v = object(value);
  id(v.run_id); hash(v.candidate_artifact_hash);
  const checkedPlan = plan(v.plan);
  if (checkedPlan.run_id !== v.run_id || checkedPlan.expected_output_artifact_hash !== v.candidate_artifact_hash ||
      !Array.isArray(v.validation_refs) || v.validation_refs.length === 0 ||
      !Array.isArray(v.limitations) || v.limitations.some((item: unknown) => typeof item !== 'string')) {
    throw new BridgeError('INVALID_EVIDENCE', 'Invalid candidate projection');
  }
  for (const value of v.validation_refs) reference(value);
  optional(v.review_ref, reference);
  return v as Candidate;
}

function verification(value: unknown): Verification {
  const v = object(value);
  hash(v.output_artifact_hash); reference(v.manifest_ref); optional(v.receipt_ref, reference);
  checkpoint(v.checkpoint);
  for (const key of ['record_consistency', 'source_verified', 'receipt_verified', 'full_history_replayable']) {
    if (typeof v[key] !== 'boolean') throw new BridgeError('INVALID_EVIDENCE', 'Invalid verification result');
  }
  if (!Array.isArray(v.limitations) || v.limitations.some((item: unknown) => typeof item !== 'string')) {
    throw new BridgeError('INVALID_EVIDENCE', 'Invalid verification limitations');
  }
  return v as Verification;
}

function decode(raw: unknown, requestId: string): UiData {
  const reply = object(raw);
  if (reply.schema_version !== UI_VERSION || reply.request_id !== requestId) {
    throw new BridgeError('INVALID_EVIDENCE', 'Native protocol version or request identity changed');
  }
  const outcome = object(reply.outcome);
  if (outcome.status === 'ERROR') {
    const failure = object(outcome.error);
    const code = string(failure.code) as UiErrorCode;
    const known = new Set<UiErrorCode>(['INVALID_REQUEST', 'INVALID_EVIDENCE', 'STALE_VIEW', 'PENDING',
      'EFFECT_UNCERTAIN', 'OWNER_UNAVAILABLE', 'BLOCKED', 'RECOVERY_REQUIRED']);
    if (!known.has(code)) throw new BridgeError('INVALID_EVIDENCE', 'Unknown native failure');
    throw new BridgeError(code, string(failure.message));
  }
  if (outcome.status !== 'SUCCESS') throw new BridgeError('INVALID_EVIDENCE', 'Unknown native outcome');
  const data = object(outcome.data);
  switch (data.kind) {
    case 'RUN': return { kind: 'RUN', view: run(data.view) };
    case 'DECISION': {
      if (data.status !== 'COMMITTED' && data.status !== 'PENDING') throw new BridgeError('INVALID_EVIDENCE', 'Invalid decision state');
      return { kind: 'DECISION', status: data.status, view: run(data.view) };
    }
    case 'HISTORY': {
      if (!Array.isArray(data.items)) throw new BridgeError('INVALID_EVIDENCE', 'Invalid run history');
      const items = data.items.map((item: unknown) => {
        const value = object(item);
        id(value.run_id);
        for (const name of ['mode', 'source_label', 'stage']) string(value[name]);
        checkpoint(value.checkpoint);
        optional(value.predecessor_run_id, id);
        if (typeof value.quarantined !== 'boolean') throw new BridgeError('INVALID_EVIDENCE', 'Invalid history status');
        return value as HistoryItem;
      });
      return { kind: 'HISTORY', items };
    }
    case 'READINESS': {
      const value = object(data.view);
      string(value.qualification);
      if (!Number.isSafeInteger(value.installed_model_count) || Number(value.installed_model_count) < 0 ||
          !Array.isArray(value.model_profiles) || value.installed_model_count !== value.model_profiles.length ||
          !Array.isArray(value.limitations) || value.limitations.some((item: unknown) => typeof item !== 'string')) {
        throw new BridgeError('INVALID_EVIDENCE', 'Invalid readiness');
      }
      optional(value.installed_runner_profile, string);
      for (const raw of value.model_profiles) {
        const profile = object(raw);
        for (const key of ['profile_id', 'profile_version', 'model_name']) string(profile[key]);
        for (const key of ['profile_digest', 'model_digest', 'tokenizer_digest']) hash(profile[key]);
      }
      return { kind: 'READINESS', view: value as Readiness };
    }
    case 'POLICIES': {
      if (!Array.isArray(data.policies)) throw new BridgeError('INVALID_EVIDENCE', 'Invalid policy catalog');
      const policies = data.policies.map((raw: unknown) => {
        const policy = object(raw);
        string(policy.policy_id); hash(policy.configuration_digest);
        optional(policy.model_profile_id, string); optional(policy.model_name, string);
        string(policy.automation_mode);
        for (const key of ['max_model_calls', 'max_context_tokens', 'max_changed_files']) {
          if (!/^(0|[1-9][0-9]*)$/.test(string(policy[key]))) {
            throw new BridgeError('INVALID_EVIDENCE', 'Invalid policy budget');
          }
        }
        if (!Array.isArray(policy.rules) || !Array.isArray(policy.protected_paths) ||
            policy.protected_paths.some((path: unknown) => typeof path !== 'string')) {
          throw new BridgeError('INVALID_EVIDENCE', 'Invalid policy details');
        }
        for (const rawRule of policy.rules) {
          const rule = object(rawRule);
          for (const key of ['rule_id', 'category', 'action', 'reason_code']) string(rule[key]);
        }
        return policy as Policy;
      });
      if (new Set(policies.map(policy => policy.policy_id)).size !== policies.length) {
        throw new BridgeError('INVALID_EVIDENCE', 'Duplicate policy identity');
      }
      return { kind: 'POLICIES', policies };
    }
    case 'PLAN': return { kind: 'PLAN', view: plan(data.view) };
    case 'CANDIDATE': return { kind: 'CANDIDATE', view: candidate(data.view) };
    case 'VERIFICATION': return { kind: 'VERIFICATION', view: verification(data.view) };
    default: throw new BridgeError('INVALID_EVIDENCE', 'Unknown native data kind');
  }
}

let sequence = 0;
export async function request(operation: Operation): Promise<UiData> {
  const requestId = `desktop-${Date.now()}-${++sequence}`;
  const raw: unknown = await invoke('ui_request', { request: {
    schema_version: UI_VERSION, request_id: requestId, operation,
  } });
  return decode(raw, requestId);
}
export const bridge = {
  ownerStatus: () => invoke<OwnerStatus>('owner_status'),
  start: (startRequest: StartRequest) => invoke<OwnerStatus>('start_wash', { request: startRequest }),
  getPreferences: () => invoke<Preferences>('get_preferences'),
  setPreferences: (preferences: Preferences) => invoke<Preferences>('set_preferences', { preferences }),
  setup: async (setupRequest: SetupRequest): Promise<SetupReport> => {
    const value = object(await invoke<unknown>('setup_action', { request: setupRequest }));
    if (value.action !== setupRequest.action || value.profile !== setupRequest.profile ||
        typeof value.success !== 'boolean' || typeof value.message !== 'string' ||
        !Array.isArray(value.limitations) || value.limitations.some(item => typeof item !== 'string')) {
      throw new BridgeError('INVALID_EVIDENCE', 'Invalid native setup result');
    }
    return value as SetupReport;
  },
};
