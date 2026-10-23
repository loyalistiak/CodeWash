// F160: Verified Rust projections are refreshed after owner hints; hints never unlock gates.
import { listen } from '@tauri-apps/api/event';
import { bridge, request, type HistoryItem, type OwnerStatus, type Preferences, type Readiness, type RunView } from './bridge';

export type Snapshot = {
  owner: OwnerStatus | null;
  readiness: Readiness | null;
  history: HistoryItem[];
  selected: RunView | null;
  preferences: Preferences | null;
  loading: boolean;
  error: string | null;
};
const current: Snapshot = { owner: null, readiness: null, history: [], selected: null, preferences: null, loading: true, error: null };
const subscribers = new Set<(value: Snapshot) => void>();
let generation = 0;

function publish() { for (const subscriber of subscribers) subscriber({ ...current }); }
export function subscribe(listener: (value: Snapshot) => void): () => void {
  subscribers.add(listener); listener({ ...current }); return () => subscribers.delete(listener);
}
export async function refresh(): Promise<void> {
  const mine = ++generation;
  current.loading = true; publish();
  try {
    const [owner, readiness, history, preferences] = await Promise.all([
      bridge.ownerStatus(), request({ kind: 'READ_READINESS' }), request({ kind: 'READ_HISTORY' }), bridge.getPreferences(),
    ]);
    if (mine !== generation) return;
    if (readiness.kind !== 'READINESS' || history.kind !== 'HISTORY') throw Error('Unexpected native view');
    const active = history.items.find(item => item.stage !== 'TERMINAL');
    let selected: RunView | null = null;
    if (active) {
      const data = await request({ kind: 'READ_RUN', run_id: active.run_id });
      if (mine !== generation) return;
      if (data.kind !== 'RUN') throw Error('Unexpected run view');
      selected = data.view;
    }
    Object.assign(current, { owner, readiness: readiness.view, history: history.items, preferences, selected, loading: false, error: null });
  } catch (error) {
    if (mine !== generation) return;
    current.error = error instanceof Error ? error.message : 'Native state is unavailable';
    current.loading = false;
    current.selected = null;
  }
  publish();
}
export async function setTheme(theme: Preferences['theme']): Promise<void> {
  const before = current.preferences;
  if (!before) return;
  current.preferences = await bridge.setPreferences({ ...before, theme });
  publish();
}
export async function toggleSidebar(): Promise<void> {
  const before = current.preferences;
  if (!before) return;
  current.preferences = await bridge.setPreferences({ ...before, sidebar_collapsed: !before.sidebar_collapsed });
  publish();
}
export async function initialize(): Promise<void> {
  await listen('owner-progress', () => { void refresh(); });
  await refresh();
}
