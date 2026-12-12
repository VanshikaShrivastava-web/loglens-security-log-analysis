const $ = (selector) => document.querySelector(selector);

async function api(url, options = {}) {
  const response = await fetch(url, { credentials: 'same-origin', ...options });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

async function loadUser() {
  const account = $('#account');
  if (!account) return;
  try {
    const data = await api('/api/me');
    account.textContent = data.authenticated ? `${data.user.name} · ${data.user.role}` : 'Console · Sign in for protected tools';
  } catch { account.textContent = 'Console'; }
}

async function getDemo() {
  const data = await api('/api/demo');
  const report = data.report || data;
  report.summary = report.summary || {};
  report.summary.total_lines = report.summary.total_lines ?? report.job?.lines_processed ?? 0;
  report.summary.flagged_count = report.summary.flagged_count ?? report.summary.total_flagged_events ?? report.flagged_events?.length ?? 0;
  return report;
}

function setStatus(message, error = false) {
  const node = $('#status');
  if (node) { node.textContent = message; node.style.color = error ? '#ff6b8b' : ''; }
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[char]));
}

function setupSidebar() {
  const nav = document.querySelector('.navlinks');
  if (!nav || document.querySelector('.back-home')) return;
  const home = document.createElement('a');
  home.className = 'back-home';
  home.href = '/';
  home.textContent = 'Back to Home';
  nav.after(home);
}

document.addEventListener('DOMContentLoaded', () => { setupSidebar(); loadUser(); });
