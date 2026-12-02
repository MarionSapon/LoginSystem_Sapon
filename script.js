(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const form = $('auth-form'), emailInput = $('email'), passwordInput = $('password');
  const confirmInput = $('confirm-password'), confirmWrap = $('confirm-wrap'), message = $('message');
  const submit = $('submit'), switchButton = $('switch-mode'), recoveryPanel = $('recovery-panel');
  const recoveryForm = $('recovery-form'), recoveryMessage = $('recovery-message');
  let creatingAccount = false;
  async function api(path, payload = {}) {
    const response = await fetch(`/api/${path}`, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || 'The server could not complete that request.');
    return result;
  }
  function setMessage(text, success = false) { message.textContent = text; message.classList.toggle('success', success); }
  function updateMode() {
    confirmWrap.classList.toggle('hidden', !creatingAccount); confirmInput.required = creatingAccount;
    passwordInput.autocomplete = creatingAccount ? 'new-password' : 'current-password';
    $('title').textContent = creatingAccount ? 'Create your account' : 'Welcome back';
    $('intro').textContent = creatingAccount ? 'Choose a strong password to get started.' : 'Sign in to continue to your account.';
    submit.textContent = creatingAccount ? 'Create account' : 'Sign in';
    $('switch-prompt').textContent = creatingAccount ? 'Already have an account?' : "Don't have an account?";
    switchButton.textContent = creatingAccount ? 'Sign In' : 'Sign Up'; setMessage('');
  }
  switchButton.addEventListener('click', () => { creatingAccount = !creatingAccount; $('recovery-code-panel').classList.add('hidden'); form.reset(); updateMode(); emailInput.focus(); });
  $('forgot-password').addEventListener('click', () => {
    form.classList.add('hidden'); $('forgot-password').classList.add('hidden'); $('switch-line').classList.add('hidden'); recoveryPanel.classList.remove('hidden');
    $('title').textContent = 'Recover your account'; $('intro').textContent = 'Use your one-time recovery code to choose a new password.';
    recoveryMessage.textContent = ''; $('recovery-email').focus();
  });
  $('back-to-signin').addEventListener('click', () => {
    recoveryPanel.classList.add('hidden'); form.classList.remove('hidden'); $('forgot-password').classList.remove('hidden'); $('switch-line').classList.remove('hidden');
    $('title').textContent = creatingAccount ? 'Create your account' : 'Welcome back'; $('intro').textContent = creatingAccount ? 'Choose a strong password to get started.' : 'Sign in to continue to your account.';
    recoveryForm.reset(); setMessage(''); emailInput.focus();
  });
  $('toggle-password').addEventListener('click', (event) => {
    const button = event.currentTarget, showing = passwordInput.type === 'text';
    passwordInput.type = showing ? 'password' : 'text'; button.textContent = showing ? 'Show' : 'Hide'; button.setAttribute('aria-pressed', String(!showing));
  });
  form.addEventListener('submit', async (event) => {
    event.preventDefault(); setMessage(''); if (!form.reportValidity()) return;
    const email = emailInput.value.trim().toLowerCase(), password = passwordInput.value;
    if (password.length < 12) { setMessage('Use a password with at least 12 characters.'); passwordInput.focus(); return; }
    if (creatingAccount && password !== confirmInput.value) { setMessage('Those passwords do not match.'); confirmInput.focus(); return; }
    submit.disabled = true; submit.textContent = creatingAccount ? 'Creating account…' : 'Signing in…';
    try {
      if (creatingAccount) {
        const result = await api('signup', { email, password }); creatingAccount = false; form.reset(); updateMode();
        $('recovery-code-display').textContent = result.recoveryCode; $('recovery-code-panel').classList.remove('hidden');
        setMessage('Account created. Save the recovery code below, then sign in.', true);
      } else { const result = await api('login', { email, password }); showSignedIn(result.email, 'You are signed in.'); }
    } catch (error) { setMessage(error.message); }
    finally { submit.disabled = false; if (!form.dataset.signedIn) submit.textContent = creatingAccount ? 'Create account' : 'Sign in'; }
  });
  recoveryForm.addEventListener('submit', async (event) => {
    event.preventDefault(); recoveryMessage.textContent = ''; recoveryMessage.classList.remove('success'); if (!recoveryForm.reportValidity()) return;
    const newPassword = $('new-password').value;
    if (newPassword.length < 12) { recoveryMessage.textContent = 'Use a password with at least 12 characters.'; $('new-password').focus(); return; }
    if (newPassword !== $('new-password-confirm').value) { recoveryMessage.textContent = 'Those passwords do not match.'; $('new-password-confirm').focus(); return; }
    const button = $('recovery-submit'); button.disabled = true; button.textContent = 'Verifying code…';
    try {
      await api('recover', { email: $('recovery-email').value.trim().toLowerCase(), code: $('recovery-code').value.trim(), password: newPassword });
      recoveryForm.reset(); recoveryMessage.textContent = 'Password reset. Your recovery code has been used. Sign in with your new password.'; recoveryMessage.classList.add('success');
    } catch (error) { recoveryMessage.textContent = error.message; $('recovery-code').value = ''; }
    finally { button.disabled = false; button.textContent = 'Reset password'; }
  });
  function showSignedIn(email, text) {
    if (form.dataset.signedIn) return;
    form.dataset.signedIn = 'true'; $('forgot-password').remove(); recoveryPanel.remove(); $('recovery-code-panel').remove(); form.reset();
    emailInput.value = email; emailInput.readOnly = true; document.querySelector('label[for="password"]')?.remove(); passwordInput.closest('.password-wrap').remove(); confirmWrap.remove(); submit.remove(); setMessage(text, true);
    const signout = switchButton.cloneNode(true); signout.textContent = 'Sign out'; switchButton.replaceWith(signout); $('switch-prompt').textContent = ''; $('switch-line').replaceChildren(signout);
    signout.addEventListener('click', async () => { try { await api('logout'); } finally { window.location.reload(); } }, { once: true });
    $('title').textContent = 'You’re signed in'; $('intro').textContent = `Signed in as ${email}`;
  }
  fetch('/api/me', { credentials: 'same-origin' }).then((r) => r.ok ? r.json() : null).then((user) => { if (user?.email) showSignedIn(user.email, 'Your session is active.'); }).catch(() => {});
})();



