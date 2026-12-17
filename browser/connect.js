'use strict';
(() => {
  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(location.search);
  const request = { clientId: params.get('client_id') || '', redirectUri: params.get('redirect_uri') || '', state: params.get('state') || '', codeChallenge: params.get('code_challenge') || '', codeChallengeMethod: params.get('code_challenge_method') || '', resource: params.get('resource') || '' };
  const assistant = $('connect-title').dataset.assistantName || 'ChatGPT';
  const reviewer = $('connect-title').dataset.reviewer === 'true';
  const status = $('connect-status');
  let token = new URLSearchParams(location.hash.slice(1)).get('login') || '';
  const storageKey = 'wa2agent-setup:' + location.search;
  let setupId;
  try { setupId = sessionStorage.getItem(storageKey); if (!setupId) { setupId = b64u(crypto.getRandomValues(new Uint8Array(32))); sessionStorage.setItem(storageKey, setupId); } } catch (_) { setupId = b64u(crypto.getRandomValues(new Uint8Array(32))); }
  let browserKey = '', newKey = null, enrolled = false, saved = false, ticket = '', portal = '', paired = false, timer;
  if (token) history.replaceState(null, '', location.pathname + location.search);
  async function call(path, body, method = 'POST') {
    const response = await fetch(path, { method: body === undefined ? 'GET' : method, credentials: 'same-origin', headers: body === undefined ? {} : { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) { const error = new Error(data.error || data.message || 'Please try again.'); error.code = data.code; error.status = response.status; throw error; }
    return data;
  }
  function error(e) { status.hidden = false; status.textContent = e.message || 'Could not reach your vault. Try again.'; }
  async function loadKey(slot) { const key = await keyStore.load(slot); if (!key) return ''; return (await crypto.subtle.exportKey('jwk', key)).d || ''; }
  async function check() {
    if (token) { await call('/api/session', { token }); token = ''; }
    let state;
    try { state = await call('/api/status'); } catch (e) { if (e.status === 401) { status.textContent = 'Sign in to your vault.'; $('connect-sign-in').hidden = false; return; } throw e; }
    if ($('connect-sending') && state.sendingSettings) {
      $('connect-sending').textContent = state.sendingSettings.sending
        ? 'Sending is on in your vault: this assistant can also send to your shared chats.'
        : 'If you turn on Sending in your vault, this assistant can also send to your shared chats.';
    }
    $('connect-sign-in').hidden = true;
    paired = linked(state);
    if (!reviewer) {
      const pending = state.sealKeyEnrolled ? await loadKey(keyStore.PENDING).catch(() => '') : '';
      browserKey = pending || await loadKey().catch(() => '');
      if (pending) { newKey = { privateKey: 'wa2k1_' + pending }; enrolled = true; saved = true; }
      else newKey = state.sealKeyEnrolled ? null : await makeKeyPair();
      $('new-key-note').hidden = Boolean(browserKey || newKey);
    }
    $('connect-form').hidden = false; $('allow').disabled = false; status.hidden = true;
  }
  function back(extra) { const url = new URL(request.redirectUri); Object.entries(extra).forEach(([k,v]) => url.searchParams.set(k,v)); if (request.state) url.searchParams.set('state', request.state); if (portal) url.searchParams.set('iss', portal); location.assign(url); }
  async function finish() {
    clearInterval(timer);
    const result = await call('/api/oauth/done', { ...request, ticket });
    try { sessionStorage.removeItem(storageKey); } catch (_) { /* Continue if browser storage is unavailable. */ }
    location.assign(result.redirect);
  }
  function linked(s) { return Boolean(s.settings?.pairedAt) && ['connected', 'syncing', 'catching_up'].includes(s.connector?.state) && !s.connector?.error && s.connector?.recovery !== 'pair'; }
  async function pairing() {
    if (paired || reviewer) { await finish(); return; }
    const state = await call('/api/status');
    const names = (state.grants || []).filter(g => g.state === 'active').map(g => g.name).filter(Boolean);
    if (state.agentConfigured) names.push('Your server agent');
    const pending = (state.grants || []).some(g => g.state === 'pending');
    $('readers').textContent = names.length ? `${[...new Set(names)].join(', ')} will read the chats you choose.` : 'No assistant can read your chats yet.';
    if (pending) $('readers').textContent += ' A connection is waiting for approval on your vault page.';
    $('backup').hidden = true; $('pair-step').hidden = false;
    const update = (s) => { $('pair-code').textContent = s.connector?.error || s.connector?.pairingCode || ''; if (linked(s)) { clearInterval(timer); $('pair-step').hidden = true; $('chat-step').hidden = false; } };
    update(state);
    if (!$('pair-step').hidden) timer = setInterval(async () => { try { update(await call('/api/status')); } catch (_) { $('pair-code').textContent = 'Reconnecting to your vault…'; } }, 3000);
  }
  $('sign-in').onclick = async () => { try { await call('/api/oauth/sign-in-code', {}); status.textContent = 'We emailed you a 6-digit code.'; $('signin-code-form').hidden = false; } catch (e) { error(e); } };
  // Keep only digits (a pasted "123 456" still works) and send the form once all six are in.
  $('signin-code').oninput = () => { const input = $('signin-code'); input.value = input.value.replace(/\D/g, '').slice(0, 6); if (input.value.length === 6) $('signin-code-form').requestSubmit(); };
  $('signin-code-form').onsubmit = async (e) => { e.preventDefault(); try { if (!portal) throw new Error('Sign-in is unavailable. Try again in a moment.'); const response = await fetch(new URL('/api/oauth/vault-check', portal), { method: 'POST', credentials: 'omit', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: $('signin-code').value }) }); const result = await response.json(); if (!response.ok) throw new Error(result.message || 'The code is invalid or expired.'); token = result.token; await check(); } catch (failure) { error(failure); } };
  $('cancel').onclick = () => back({ error: 'access_denied' });
  $('connect-form').onsubmit = async (e) => {
    e.preventDefault(); $('allow').disabled = true;
    try {
      if (newKey && !enrolled) {
        try { await keyStore.save(newKey.raw, keyStore.PENDING); saved = true; } catch (_) { saved = false; }
        try { await call('/api/seal-key/first', { publicKey: newKey.publicKey }, 'PUT'); }
        catch (failure) { if (failure.code !== 'key_exists') throw failure; }
        // A lost enrollment response may leave this exact key enrolled. The
        // approval checks the private key against the vault before promotion.
        enrolled = true;
        browserKey = newKey.privateKey;
      }
      let grant;
      const usedSavedKey = !$('connect-key').value.trim() && Boolean(browserKey);
      try { grant = await call('/api/oauth/approve', { ...request, setupId, key: $('connect-key').value.trim() || browserKey }); }
      catch (failure) {
        if (failure.code === 'key_mismatch' && usedSavedKey) {
          await keyStore.discard(newKey ? keyStore.PENDING : keyStore.SEAL);
          newKey = null; browserKey = ''; enrolled = false; saved = false;
          $('new-key-note').hidden = false; $('connect-key').focus();
          throw new Error('The saved key does not match your vault. Paste your current key, or press Allow to request approval.');
        }
        throw failure;
      }
      if (newKey && saved) { try { await keyStore.promote(newKey.publicKey); } catch (_) { saved = false; } }
      ticket = grant.ticket; $('connect-form').hidden = true;
      if (newKey) { $('backup-key').textContent = newKey.privateKey; $('backup-continue').textContent = saved ? 'Skip' : 'I saved my key'; $('backup').hidden = false; }
      else await pairing();
    } catch (failure) { error(failure); $('allow').disabled = false; }
  };
  $('copy-backup').onclick = () => navigator.clipboard.writeText(newKey.privateKey).catch(error);
  $('download-backup').onclick = () => { const url = URL.createObjectURL(new Blob([newKey.privateKey + '\n'], { type: 'text/plain' })); const a = document.createElement('a'); a.href = url; a.download = 'wa2agent-backup-key.txt'; a.click(); URL.revokeObjectURL(url); };
  $('backup-continue').onclick = () => pairing().catch(error);
  $('pair-form').onsubmit = async (e) => { e.preventDefault(); try { await call('/api/pair', { phone: $('phone').value }); $('pair-code').textContent = 'Requesting a code from WhatsApp…'; } catch (failure) { error(failure); } };
  $('chat-form').onsubmit = async (e) => { e.preventDefault(); try { const mode = new FormData(e.target).get('choice'); if (mode !== 'selected') await call('/api/selection', { selection: { mode, chatIds: [], excludeArchived: false } }, 'PUT'); await finish(); } catch (failure) { error(failure); } };
  document.querySelectorAll('.skip').forEach(button => button.onclick = () => finish().catch(error));
  call('/api/sign-in').then(result => { portal = result.url || ''; $('sign-in').disabled = !portal; $('connect-more').href = portal + '/docs'; $('switch-vault').href = portal + '/oauth/switch' + location.search; $('switch-vault').hidden = !portal; }).catch(() => {});
  check().catch(error);
})();
