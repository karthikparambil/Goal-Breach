/* ── Toast ─────────────────────────────────────────────────── */
function showToast(message, type = 'info', duration = 3500) {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const icons = { success: '✓', error: '✗', info: '·', already_solved: '·' };
  const toast = document.createElement('div');
  toast.className = `toast ${type === 'already_solved' ? 'info' : type}`;
  toast.innerHTML = `<span style="font-family:var(--font-m);color:var(--text-2)">${icons[type]||'·'}</span><span>${message}</span>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.animation = 'fadeOut .25s ease forwards';
    toast.addEventListener('animationend', () => toast.remove());
  }, duration);
}

/* ── Flag submission ────────────────────────────────────────── */
async function submitFlag(challengeId) {
  const input  = document.getElementById(`flag-input-${challengeId}`);
  const btn    = document.getElementById(`submit-btn-${challengeId}`);
  const card   = document.getElementById(`card-${challengeId}`);
  const footer = document.getElementById(`footer-${challengeId}`);
  const flag   = (input?.value || '').trim();

  if (!flag) { showToast('Enter a flag first.', 'error'); input?.focus(); return; }

  if (btn) { btn.disabled = true; btn.textContent = '…'; }
  if (input) input.disabled = true;

  try {
    const res  = await fetch('/submit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challenge_id: challengeId, flag }),
    });
    const data = await res.json();

    if (data.status === 'correct') {
      showToast(data.message, 'success');
      if (card) card.classList.add('thm-item-solved');
      // Lock the input showing the actual submitted flag
      if (input) {
        input.value    = flag;
        input.disabled = true;
        input.classList.add('thm-ans-input-solved');
      }
      if (btn) {
        btn.disabled   = true;
        btn.textContent = '✓ Correct';
        btn.classList.replace('thm-check-btn', 'thm-btn-correct');
      }

    } else if (data.status === 'already_solved') {
      showToast(data.message, 'already_solved');
      if (btn) { btn.disabled = false; btn.textContent = 'Check Answer'; }
      if (input) input.disabled = false;

    } else {
      showToast(data.message, 'error');
      if (input) { input.value = ''; input.disabled = false; input.focus(); }
      if (btn) { btn.disabled = false; btn.textContent = 'Check Answer'; }
    }

  } catch {
    showToast('Network error — try again.', 'error');
    if (input) input.disabled = false;
    if (btn) { btn.disabled = false; btn.textContent = 'Check Answer'; }
  }
}

/* ── Wire up on DOM ready ───────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {

  // Check Answer button clicks — CSP-safe event delegation
  document.addEventListener('click', e => {
    const btn = e.target.closest('.thm-check-btn[data-id]');
    if (btn) submitFlag(Number(btn.dataset.id));
  });

  // Enter key on flag inputs
  document.querySelectorAll('.thm-ans-input').forEach(input => {
    input.addEventListener('keydown', e => {
      if (e.key === 'Enter') {
        submitFlag(Number(input.id.replace('flag-input-', '')));
      }
    });
  });

  // Confirm dialogs for destructive forms (CSP-safe, replaces onclick confirm)
  document.addEventListener('submit', e => {
    const msg = e.target.dataset.confirm;
    if (msg && !confirm(msg)) e.preventDefault();
  });

});
