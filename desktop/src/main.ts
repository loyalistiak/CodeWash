// F158: Transitional live shell. The full reviewed screen system is wired in later files.
import { initialize, refresh, setTheme, subscribe, toggleSidebar } from './state';

const root = document.querySelector<HTMLElement>('#app');
if (!root) throw Error('CodeWash root is missing');
root.innerHTML = `<header><button id="sidebar" aria-label="Toggle sidebar" aria-controls="navigation" title="Toggle sidebar">CW</button><strong>CodeWash</strong><span class="spacer"></span><button id="theme" type="button">Theme</button></header>
  <div class="layout"><nav id="navigation" aria-label="CodeWash navigation"><span>Workspace</span><span>Runs</span><span>Evidence</span><span>Settings</span></nav>
  <section><p class="eyebrow">LOCAL SYSTEM</p><h1>CodeWash</h1><p class="intro">Source, decisions, validation and provenance in one local flow.</p>
    <div class="cards"><article><h2>Engine readiness</h2><p id="readiness">Loading verified state…</p></article>
    <article><h2>Owner</h2><p id="owner">Checking owner…</p></article>
    <article><h2>Run history</h2><p id="history">Checking journal…</p></article></div>
    <p id="error" role="alert"></p><button id="refresh" type="button">Refresh state</button>
    <p class="footnote">Decisions require the current run binding. Progress alone cannot authorize a change.</p>
  </section></div>`;
const element = (id: string) => {
  const found = document.getElementById(id); if (!found) throw Error(`Missing ${id}`); return found;
};
element('refresh').addEventListener('click', () => { void refresh(); });
element('theme').addEventListener('click', () => {
  const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  void setTheme(next).catch((error: unknown) => { element('error').textContent = String(error); });
});
element('sidebar').addEventListener('click', () => {
  void toggleSidebar().catch((error: unknown) => { element('error').textContent = String(error); });
});
subscribe(snapshot => {
  const theme = snapshot.preferences?.theme ?? 'system';
  document.documentElement.dataset.theme = theme;
  document.documentElement.dataset.sidebar = snapshot.preferences?.sidebar_collapsed ? 'closed' : 'open';
  element('sidebar').setAttribute('aria-expanded', snapshot.preferences?.sidebar_collapsed ? 'false' : 'true');
  element('theme').textContent = `Theme: ${theme}`;
  element('owner').textContent = snapshot.loading ? 'Checking owner…' : snapshot.owner?.status ?? 'Unavailable';
  element('readiness').textContent = snapshot.loading ? 'Loading verified state…' :
    snapshot.readiness ? `${snapshot.readiness.qualification} · ${snapshot.readiness.installed_model_count} local model(s)` : 'Unavailable';
  element('history').textContent = snapshot.loading ? 'Checking journal…' :
    `${snapshot.history.length} recorded run(s)${snapshot.selected ? ` · active ${snapshot.selected.stage}` : ''}`;
  element('error').textContent = snapshot.error ?? '';
});
void initialize().catch((error: unknown) => { element('error').textContent = String(error); });
