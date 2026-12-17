'use strict';
// Reading page. Readable on purpose, so an agent or reviewer can check it:
// the key is typed into this page, or kept by this browser since setup
// (keystore.js), used only by WebCrypto in this browser and never sent. The
// only requests are GET /api/messages (link token) and GET /api/batch (batch
// ID), both on this vault, with the token or ID in the Authorization header,
// and, for a key link from replace_key, PUT /api/seal-key/link with the link
// token and the new PUBLIC key. A key in the link (#k=) is ignored: keys never
// belong in links.
(() => {
  const PKCS8_X25519 = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20];
  const INFO = new TextEncoder().encode('wa2agent-e2e-v0');
  const KEY_RE = /^wa2k1_[A-Za-z0-9_-]{43}$/;
  const BATCH_RE = /^[0-9a-f]{32}$/;
  const TOKEN_RE = /^[A-Za-z0-9_-]{16,256}$/;
  const MAX_FILE = 10 * 1024 * 1024;
  const MESSAGE_FIELDS = ['text', 'media_caption', 'filename', 'reaction_emoji', 'buttons', 'media_text', 'latitude', 'longitude', 'location_name', 'location_address'];
  const LOCATION_FIELDS = ['name', 'address', 'latitude', 'longitude'];
  const $ = (id) => document.getElementById(id);

  const TEXT = {
    start: 'Enter the batch ID from the export email and your key. Or enter your key and choose the attached file.',
    loading: 'Loading the encrypted export…',
    linkLoaded: 'Enter your key to open the messages from this link.',
    fileLoaded: 'Export loaded. Enter your key to read the messages.',
    empty: 'No messages in this range.',
  };
  const ERRORS = {
    link_expired: 'This message link has expired. Links work for 24 hours. Fetch the messages from your vault again to get a new link.',
    link_invalid: 'This message link is not valid. Copy the whole link again, or fetch the messages from your vault again for a new link.',
    credential_revoked: 'Agent access to this vault changed after this link was made, so the link no longer works. Reconnect your agent with its current credential, then fetch the messages again.',
    chat_not_shared: 'This chat is no longer shared, so its messages cannot be opened here. The vault owner can share it again in the vault settings.',
    batch_malformed: 'That is not a valid batch ID. Check the ID in the export email, or choose the attachment file instead.',
    batch_unknown: 'This vault has no batch with that ID. Check the ID in the export email, or choose the attachment file instead.',
    batch_expired: 'This batch is more than 7 days old, so it can no longer be opened here. Choose the attachment file from the export email instead.',
    batch_unavailable: 'This batch can no longer be opened here, because the email export settings changed after it was sent. Choose the attachment file from the export email instead.',
    vault_deleting: 'This vault is being deleted, so it can no longer send messages. You can still open an export file you already have.',
    not_ready: 'Your vault is not ready yet. Try again in a few minutes.',
    key_malformed: 'That is not a vault key. The key starts with wa2k1_ and is in the note you saved at setup.',
    key_wrong: 'This key does not open these messages. Check that you used the key from your vault setup note. If the key was replaced, older messages need the old key.',
    file_not_export: 'This is not an encrypted wa2agent export file. Choose the .wa2e.json file attached to the export email, or enter the batch ID instead.',
    file_too_large: 'This file is too large to be an export. Enter the batch ID from the export email instead.',
    file_damaged: 'This export was changed or damaged after it was sent, so it cannot be trusted. Enter the batch ID from the export email instead.',
    network: 'Could not reach your vault. Check the connection and try again, or choose the attachment file from the export email.',
    no_x25519: 'This browser cannot open encrypted messages. Use a current version of Chrome, Safari or Firefox.',
    stored_key_wrong: 'The key kept in this browser does not open these messages. They may be from before a key change. Enter the key from your saved note instead.',
    rekey_invalid: 'This key link is not valid. Call replace_key again for a new link.',
    rekey_refused: 'This key link has expired, was already used, or belongs to a replaced agent credential. Call replace_key again for a new link.',
    rekey_failed: 'Could not save the new key in your vault. Call replace_key again for a new link.',
    rekey_unclear: 'Could not confirm that your vault saved the new key. This browser keeps it as a pending key. Fetch messages from your vault and open the reading link: if they open, the new key is in use. If not, call replace_key again.',
  };
  // Which controls each approved state shows (docs: tools/ld2-reading-page.html).
  const LAYOUT = {
    start: { form: true, batch: true, file: 'open' },
    loaded: { form: true, file: 'collapsed' },
    loading: {},
    linkError: { file: 'collapsed' },
    gone: { form: true, file: 'open' },
    result: {},
    unsupported: { snippet: true },
  };
  const ERROR_LAYOUT = {
    link_expired: 'linkError', link_invalid: 'linkError', credential_revoked: 'linkError', chat_not_shared: 'linkError', not_ready: 'linkError',
    batch_malformed: 'start', batch_unknown: 'start', file_not_export: 'start', file_too_large: 'start', file_damaged: 'start', network: 'start',
    batch_expired: 'gone', batch_unavailable: 'gone', vault_deleting: 'gone',
    no_x25519: 'unsupported',
    rekey_invalid: 'linkError', rekey_refused: 'linkError', rekey_failed: 'linkError', rekey_unclear: 'linkError',
  };

  // This page keeps a CryptoKey for "Show older messages". A key typed here
  // is imported as non-extractable. A key loaded from browser storage is extractable.
  const state = { source: null, token: '', after: null, batchId: '', payload: null, key: null, stored: null, busy: false };

  function show(layoutName, message, isError) {
    const layout = LAYOUT[layoutName];
    const status = $('status');
    status.textContent = isError ? 'Error: ' + message : message;
    status.className = (isError ? 'error' : 'notice') + ' box';
    status.setAttribute('role', isError ? 'alert' : 'status');
    $('key-form').hidden = !layout.form;
    $('batch-row').hidden = !layout.batch;
    $('file-row').hidden = !layout.file;
    $('file-summary').hidden = layout.file !== 'collapsed';
    $('file-details').open = layout.file === 'open';
    $('snippet').hidden = !layout.snippet;
    if (layoutName !== 'result') {
      $('out').textContent = '';
      $('older').hidden = true;
    }
  }
  function fail(code) {
    show(ERROR_LAYOUT[code] || (state.payload ? 'loaded' : 'start'), ERRORS[code], true);
  }

  function unb64u(text) {
    if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return null;
    const b64 = text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - text.length % 4) % 4);
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  }
  async function supportsX25519() {
    try {
      const pair = await crypto.subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']);
      return Boolean(pair && pair.privateKey);
    } catch (_) {
      return false;
    }
  }
  async function importKey(text) {
    if (!KEY_RE.test(text)) return null;
    const raw = unb64u(text.slice(6));
    if (!raw || raw.length !== 32) return null;
    try {
      return await crypto.subtle.importKey('pkcs8', new Uint8Array([...PKCS8_X25519, ...raw]), { name: 'X25519' }, false, ['deriveBits']);
    } catch (_) {
      return null;
    }
  }
  // One sealed value: base64url(ephemeral public key 32 | nonce 12 | ciphertext
  // and tag), X25519 + HKDF-SHA256 (salt: ephemeral key) + AES-256-GCM with the
  // message ID as associated data. Returns text, or throws 'damaged' or 'key'.
  async function openSealed(key, msgId, value) {
    const data = unb64u(value);
    if (!data || data.length < 32 + 12 + 16) throw new Error('damaged');
    const eph = data.slice(0, 32);
    try {
      const pub = await crypto.subtle.importKey('raw', eph, { name: 'X25519' }, false, []);
      const shared = await crypto.subtle.deriveBits({ name: 'X25519', public: pub }, key, 256);
      const hkdf = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
      const aes = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: eph, info: INFO }, hkdf, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(32, 44), additionalData: new TextEncoder().encode(msgId) }, aes, data.slice(44));
      return new TextDecoder().decode(plain);
    } catch (_) {
      throw new Error('key');
    }
  }
  // Opens every sealed field of a record. Empty values stay empty.
  async function openRecord(key, record, fields) {
    const out = { ...record };
    const tally = { sealed: 0, failed: 0, damaged: 0 };
    await Promise.all(fields.map(async (field) => {
      const value = record[field];
      if (typeof value !== 'string' || value === '') return;
      tally.sealed++;
      try {
        out[field] = await openSealed(key, String(record.msg_id), value);
      } catch (e) {
        tally.failed++;
        if (e.message === 'damaged') tally.damaged++;
        out[field] = null;
      }
    }));
    out.failed = tally.failed > 0;
    return { out, tally };
  }

  function exportShape(p) {
    if (!p || typeof p !== 'object' || Array.isArray(p) || !Array.isArray(p.messages)) return false;
    if (!Array.isArray(p.chats) && !(p.chat && typeof p.chat === 'object')) return false;
    return p.messages.every((m) => m && typeof m === 'object' && typeof m.msg_id === 'string');
  }
  function linkPayload(reply) {
    return { chats: [reply.chat], messages: reply.messages, contacts: [], locations: [] };
  }

  function whenText(ts) {
    const d = new Date(Number(ts) * 1000);
    return isNaN(d) ? '' : d.toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
  }
  function senderName(m, contacts) {
    if (m.from_me === 1 || m.from_me === true) return 'You';
    if (m.sender_name) return m.sender_name;
    const c = contacts.get(m.sender_jid);
    if (c) return c.full_name || c.push_name || c.first_name || c.business_name || c.system_name || m.sender_jid;
    return String(m.sender_jid || '').split('@')[0] || 'Unknown';
  }
  function bodyText(m, location) {
    const original = originalBodyText(m, location);
    if (!m.media_text) return original;
    return [original, `[Machine-generated ${m.media_text_kind}] ${m.media_text}`].filter(Boolean).join('\n');
  }
  function originalBodyText(m, location) {
    const parts = [m.text || m.reaction_emoji];
    if (!parts[0]) {
      if (m.media_type) parts.push('[' + m.media_type + (m.filename ? ': ' + m.filename : '') + ']');
      if (m.media_caption) parts.push(m.media_caption);
    }
    const { latitude, longitude } = location || m;
    const coords = latitude != null && longitude != null ? latitude + ', ' + longitude : '';
    const name = location ? location.name : m.location_name;
    const address = location ? location.address : m.location_address;
    parts.push([name, address, coords].filter(Boolean).join(', '));
    return parts.filter(Boolean).join(' ');
  }

  // Decrypts the loaded payload and shows it. Returns 'ok', or the error code
  // when no sealed value opened (wrong key or damaged data).
  async function decryptAndShow() {
    const p = state.payload;
    const contacts = new Map((p.contacts || []).map((c) => [c.jid, c]));
    const names = new Map((p.chats || []).map((c) => [c.jid, c.name]));
    const opened = await Promise.all(p.messages.map((m) => openRecord(state.key, m, MESSAGE_FIELDS)));
    const locations = await Promise.all((p.locations || []).filter((l) => l && typeof l.msg_id === 'string').map((l) => openRecord(state.key, l, LOCATION_FIELDS)));
    const byMessage = new Map(locations.map(({ out }) => [out.chat_jid + '\n' + out.msg_id, out]));
    const tally = { sealed: 0, failed: 0, damaged: 0 };
    for (const { tally: t } of [...opened, ...locations]) { tally.sealed += t.sealed; tally.failed += t.failed; tally.damaged += t.damaged; }
    if (tally.sealed > 0 && tally.failed === tally.sealed) {
      return tally.damaged > 0 ? 'file_damaged' : 'key_wrong';
    }
    const messages = opened.map(({ out }) => {
      const loc = byMessage.get(out.chat_jid + '\n' + out.msg_id);
      if (loc && loc.failed) out.failed = true;
      return { m: out, loc };
    });
    messages.sort((a, b) => Number(a.m.ts) - Number(b.m.ts));
    const chats = new Map();
    for (const item of messages) {
      const jid = item.m.chat_jid || (p.chats[0] && p.chats[0].jid) || '';
      if (!chats.has(jid)) chats.set(jid, []);
      chats.get(jid).push(item);
    }
    const out = $('out');
    out.textContent = '';
    for (const [jid, items] of chats) {
      const section = document.createElement('section');
      section.className = 'chat';
      const h = document.createElement('h2');
      h.textContent = 'Chat: ' + (names.get(jid) || items[0].m.chat_name || jid);
      const list = document.createElement('ol');
      for (const { m, loc } of items) {
        const li = document.createElement('li');
        const when = document.createElement('span');
        when.className = 'when';
        when.textContent = '[' + whenText(m.ts) + ']';
        li.append(when, ' ' + senderName(m, contacts) + ': ');
        if (m.failed) {
          const failed = document.createElement('span');
          failed.className = 'failed';
          failed.textContent = '(could not be opened)';
          li.append(failed);
        } else {
          li.append(bodyText(m, loc));
        }
        list.append(li);
      }
      section.append(h, list);
      out.append(section);
    }
    const total = messages.length;
    const failed = messages.filter((item) => item.m.failed).length;
    const chatWord = chats.size === 1 ? 'chat' : 'chats';
    let summary;
    if (total === 0) summary = TEXT.empty;
    else if (failed === 0) summary = `Decrypted ${total} message${total === 1 ? '' : 's'} from ${chats.size} ${chatWord}.`;
    else summary = `Decrypted ${total - failed} of ${total} messages from ${chats.size} ${chatWord}. ${failed} message${failed === 1 ? '' : 's'} could not be opened. It may use a key from before a key change, or it was damaged.`;
    show('result', summary, false);
    $('older').hidden = !(state.source === 'link' && state.nextCursor && state.after === null);
    return 'ok';
  }

  // A payload is loaded: open it with the key this browser keeps, if any.
  // Otherwise, or if that key does not fit, ask for the key as before.
  // A pending key (one the vault may have saved after a lost reply) is tried
  // next and, if it fits, becomes the key in use.
  async function promptOrOpen(prompt) {
    const pending = await keyStore.load(keyStore.PENDING);
    const old = await keyStore.loadOld();
    if (!state.stored && !pending && !old.length) return show('loaded', prompt, false);
    // Keys set aside after a key change still open messages sealed to them.
    for (const key of [state.stored, pending, ...old]) {
      if (!key) continue;
      state.key = key;
      const result = await decryptAndShow();
      if (result === 'ok') {
        if (key === pending) {
          try { await keyStore.promote(); state.stored = pending; } catch (_) { /* still pending */ }
        }
        return;
      }
      state.key = null;
      if (result === 'file_damaged') {
        state.payload = null;
        return fail(result);
      }
    }
    show('loaded', ERRORS.stored_key_wrong, true);
  }

  async function tryKey(text) {
    if (!KEY_RE.test(text)) return fail('key_malformed');
    const key = await importKey(text);
    if (!key) return fail('key_malformed');
    state.key = key;
    const result = await decryptAndShow();
    if (result !== 'ok') {
      state.key = null;
      // Damaged data cannot be retried with another key; start again.
      if (result === 'file_damaged') state.payload = null;
      fail(result);
    }
  }

  function errorCode(status, body) {
    const code = body && typeof body.code === 'string' ? body.code : '';
    if (status === 410 && code !== 'batch_expired') return 'vault_deleting';
    if (['link_expired', 'link_invalid', 'credential_revoked', 'chat_not_shared', 'batch_unknown', 'batch_expired', 'batch_unavailable'].includes(code)) return code;
    if (code === 'invalid_query') return 'link_invalid';
    if (status === 503) return 'not_ready';
    return 'network';
  }
  // GET on this vault with the Authorization header only: no cookies, no
  // query secrets, no key. Returns {ok, body} or {code}.
  async function vaultGet(path, credential) {
    let response;
    try {
      response = await fetch(path, { method: 'GET', headers: { Authorization: 'Bearer ' + credential }, credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
    } catch (_) {
      return { code: 'network' };
    }
    let body = null;
    try { body = await response.json(); } catch (_) { body = null; }
    if (!response.ok) return { code: errorCode(response.status, body) };
    if (!body || typeof body !== 'object') return { code: 'network' };
    return { ok: true, body };
  }
  function messagesPath(cursor) {
    const q = new URLSearchParams();
    if (state.after !== null) q.set('after', state.after);
    if (cursor) q.set('cursor', cursor);
    const query = q.toString();
    return '/api/messages' + (query ? '?' + query : '');
  }
  async function loadLink() {
    if (!TOKEN_RE.test(state.token)) return fail('link_invalid');
    show('loading', TEXT.loading, false);
    let reply = await vaultGet(messagesPath(''), state.token);
    if (!reply.ok) return fail(reply.code);
    if (!exportShape(linkPayload(reply.body))) return fail('network');
    const messages = [...reply.body.messages];
    let cursor = reply.body.nextCursor || '';
    // With "after", pages run forward in time: read them all (bounded).
    for (let page = 0; state.after !== null && cursor && page < 40; page++) {
      reply = await vaultGet(messagesPath(cursor), state.token);
      if (!reply.ok) return fail(reply.code);
      messages.push(...reply.body.messages);
      cursor = reply.body.nextCursor || '';
    }
    state.payload = linkPayload({ chat: reply.body.chat, messages });
    state.nextCursor = cursor;
    if (messages.length === 0) return show('result', TEXT.empty, false);
    await promptOrOpen(TEXT.linkLoaded);
  }
  async function loadBatch(id) {
    show('loading', TEXT.loading, false);
    const reply = await vaultGet('/api/batch', id);
    if (!reply.ok) {
      state.payload = null;
      fail(reply.code);
      if (reply.code === 'batch_unknown') $('batch').value = id;
      return false;
    }
    if (!exportShape(reply.body)) {
      fail('network');
      return false;
    }
    state.source = 'batch';
    state.batchId = id;
    state.payload = reply.body;
    return true;
  }
  async function batchLoadedPrompt() {
    if (state.payload.messages.length === 0) return show('result', TEXT.empty, false);
    await promptOrOpen(`Batch ${state.batchId} loaded. Enter your key to read the messages.`);
  }

  async function onSubmit(event) {
    event.preventDefault();
    if (state.busy) return;
    state.busy = true;
    try {
      const keyText = $('key').value.trim();
      if (!state.payload) {
        const typed = $('batch').value.trim().toLowerCase();
        if (typed && !BATCH_RE.test(typed)) {
          fail('batch_malformed');
          $('batch').value = typed;
          return;
        }
        if (!KEY_RE.test(keyText)) {
          const keep = $('batch').value;
          fail('key_malformed');
          $('batch').value = keep;
          $('key').value = '';
          return;
        }
        if (!typed) {
          // A key alone: keep it in the field until a file is chosen.
          show('start', TEXT.start, false);
          return;
        }
        $('key').value = '';
        if (!(await loadBatch(typed))) return;
        if (state.payload.messages.length === 0) return show('result', TEXT.empty, false);
      }
      $('key').value = '';
      await tryKey(keyText);
    } finally {
      state.busy = false;
    }
  }

  async function onFile(event) {
    const file = event.target.files && event.target.files[0];
    event.target.value = '';
    if (!file || state.busy) return;
    state.busy = true;
    try {
      state.payload = null;
      if (file.size > MAX_FILE) return fail('file_too_large');
      const text = await file.text();
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch (_) {
        // A cut or edited export still looks like one; anything else is not an export.
        return fail(/"msg_id"\s*:/.test(text) && /"messages"\s*:/.test(text) ? 'file_damaged' : 'file_not_export');
      }
      if (!exportShape(parsed)) return fail('file_not_export');
      state.source = 'file';
      state.payload = parsed.chat && !Array.isArray(parsed.chats) ? linkPayload(parsed) : parsed;
      state.nextCursor = '';
      if (state.payload.messages.length === 0) return show('result', TEXT.empty, false);
      const keyText = $('key').value.trim();
      if (!keyText) return promptOrOpen(TEXT.fileLoaded);
      $('key').value = '';
      await tryKey(keyText);
    } finally {
      state.busy = false;
    }
  }

  async function onOlder() {
    if (state.busy || !state.nextCursor || !state.key) return;
    state.busy = true;
    $('older').disabled = true;
    try {
      const reply = await vaultGet(messagesPath(state.nextCursor), state.token);
      if (!reply.ok) return fail(reply.code);
      state.payload.messages = [...reply.body.messages, ...state.payload.messages];
      state.nextCursor = reply.body.nextCursor || '';
      const result = await decryptAndShow();
      if (result !== 'ok') fail(result);
    } finally {
      $('older').disabled = false;
      state.busy = false;
    }
  }

  // Key link from replace_key: make a new key pair here, keep the private
  // key in this browser as pending, send only the public half with the link
  // token, and make the pending key the key in use once the vault confirms.
  // An unclear failure keeps the pending key, since the vault may have saved
  // it. If the browser cannot keep it, show it once so it is not lost.
  async function rekey(token) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return fail('rekey_invalid');
    show('loading', 'Creating a new key…', false);
    let pair;
    try { pair = await makeKeyPair(); } catch (_) { return fail('no_x25519'); }
    let kept = true;
    try { await keyStore.save(pair.raw, keyStore.PENDING); } catch (_) { kept = false; }
    let response;
    let body = null;
    try {
      response = await fetch('/api/seal-key/link', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ token, publicKey: pair.publicKey }), credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
      try { body = await response.json(); } catch (_) { body = null; }
    } catch (_) {
      response = null;
    }
    const refused = response && [400, 401, 410].includes(response.status);
    const saved = response && (response.ok || (body && body.code === 'key_saved'));
    if (refused) {
      await keyStore.discard();
      return fail(response.status === 401 ? 'rekey_refused' : response.status === 410 ? 'vault_deleting' : 'rekey_failed');
    }
    if (!saved) {
      if (kept) return fail('rekey_unclear');
      return show('result', 'Could not confirm that your vault saved the new key, and this browser could not keep it. Save this key now, like a password; it is shown only once: ' + pair.privateKey, true);
    }
    // 503 key_saved: the vault saved the key but could not confirm that
    // collection restarted on it. Keep the key; do not claim it is in use.
    const unconfirmed = !response.ok;
    if (kept) {
      try {
        await keyStore.promote(pair.publicKey);
        state.stored = await keyStore.load();
        if (unconfirmed) return show('result', 'Your vault saved the new key, and this browser keeps it. But the vault could not confirm that WhatsApp collection restarted with it. Email info@wa2agent.link so we can check your vault.', true);
        return show('result', 'New key created and kept in this browser. New messages are encrypted to it. If this browser had your previous key, it keeps it, so older messages still open here. Fetch the messages from your vault again for a new reading link.', false);
      } catch (_) { /* fall through: show the key */ }
    }
    const lead = unconfirmed ? 'Your vault saved the new key, but could not confirm that WhatsApp collection restarted with it. Email info@wa2agent.link. This browser could not keep the key.' : 'New key created, but this browser could not keep it.';
    show('result', lead + ' Save this key now, like a password; it is shown only once: ' + pair.privateKey, true);
  }

  async function start() {
    // Read the link, then remove it from the address bar and history. Only t,
    // b and after are used; a key in the link is never read.
    const params = new URLSearchParams(location.hash.slice(1));
    if (location.hash) history.replaceState(null, '', location.pathname);
    window.addEventListener('hashchange', () => location.reload());
    state.token = params.get('t') || '';
    const batchId = (params.get('b') || '').trim().toLowerCase();
    const after = params.get('after');
    state.after = after && /^\d{1,12}$/.test(after) ? after : null;
    $('key-form').addEventListener('submit', onSubmit);
    $('file').addEventListener('change', onFile);
    $('older').addEventListener('click', onOlder);
    if (!(await supportsX25519())) return fail('no_x25519');
    if (params.has('rekey')) {
      // Nothing changes until the owner confirms: an agent made this link,
      // and a new key ends every assistant connection.
      show('result', 'An agent asked to replace your vault\'s encryption key. Continue only if you asked for this. A new key ends every assistant connection. If this browser has your current key, it keeps it for older messages.', false);
      const confirm = $('rekey-confirm');
      confirm.hidden = false;
      confirm.onclick = async () => {
        confirm.hidden = true;
        state.busy = true;
        try { await rekey(params.get('rekey') || ''); } finally { state.busy = false; }
      };
      return;
    }
    state.stored = await keyStore.load();
    if (params.has('t')) {
      state.source = 'link';
      state.busy = true;
      try { await loadLink(); } finally { state.busy = false; }
      return;
    }
    if (params.has('b')) {
      if (!BATCH_RE.test(batchId)) {
        fail('batch_malformed');
        $('batch').value = params.get('b');
        return;
      }
      state.busy = true;
      try {
        if (await loadBatch(batchId)) await batchLoadedPrompt();
      } finally { state.busy = false; }
      return;
    }
    show('start', TEXT.start, false);
  }
  start();
})();
