'use strict';
// Keeps the vault's private key in this browser's storage for this vault.
// The key is imported as an extractable CryptoKey so the assistant connection
// page can read it out and send it to this vault when the owner presses Allow.
const keyStore = (() => {
  const DB = 'wa2agent-vault';
  const STORE = 'keys';
  // 'seal' is the key in use. 'pending' holds a new key until the vault has
  // confirmed it. A key is never deleted: a replaced, refused or mismatched key
  // is set aside under 'old:' (it may be the only key for older messages), and
  // the reading page still tries it.
  const SEAL = 'seal';
  const PENDING = 'pending';
  const OLD = 'old:';
  const PKCS8_X25519 = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20];
  function openDb() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB, 1);
      request.onupgradeneeded = () => request.result.createObjectStore(STORE);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }
  async function run(mode, work) {
    const db = await openDb();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, mode);
        const request = work(tx.objectStore(STORE));
        tx.oncomplete = () => resolve(request.result);
        tx.onerror = tx.onabort = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }
  // The saved key, or null when there is none or storage is unavailable.
  async function load(slot = SEAL) {
    try {
      const key = await run('readonly', (store) => store.get(slot));
      return key instanceof CryptoKey ? key : null;
    } catch (_) {
      return null;
    }
  }
  // The key's public half, base64url, as the vault reports it.
  async function publicOf(key) {
    try { return (await crypto.subtle.exportKey('jwk', key)).x || ''; } catch (_) { return ''; }
  }
  // Moves the key in a slot aside under a new 'old:' name. Nothing is lost.
  async function setAside(slot) {
    const key = await load(slot);
    if (!key) return;
    const name = OLD + Date.now() + ':' + Math.random().toString(36).slice(2) + ':' + slot;
    await run('readwrite', (store) => { store.put(key, name); return store.delete(slot); });
  }
  // Keys set aside, newest first. Reading tries them for older messages.
  async function loadOld() {
    try {
      const names = await run('readonly', (store) => store.getAllKeys());
      const old = names.filter((n) => typeof n === 'string' && n.startsWith(OLD)).sort().reverse();
      const keys = [];
      for (const name of old) { const key = await load(name); if (key) keys.push(key); }
      return keys;
    } catch (_) {
      return [];
    }
  }
  // Saves the 32-byte private key in a slot, setting aside a different key it
  // held, and asks the browser not to clear this site's storage when space
  // runs low. Throws if the key cannot be read back.
  // Import the key as extractable so the assistant connection page can export
  // it and send it to this vault when the owner presses Allow.
  async function save(raw, slot = SEAL) {
    const key = await crypto.subtle.importKey('pkcs8', new Uint8Array([...PKCS8_X25519, ...raw]), { name: 'X25519' }, true, ['deriveBits']);
    const held = await load(slot);
    if (held && await publicOf(held) !== await publicOf(key)) await setAside(slot);
    await run('readwrite', (store) => store.put(key, slot));
    try {
      if (navigator.storage && navigator.storage.persist) await navigator.storage.persist();
    } catch (_) { /* best effort */ }
    if (!(await load(slot))) throw new Error('key not saved');
  }
  // The vault confirmed a key: it becomes the key in use, and the previous key
  // is set aside. With publicKey, only the key with that public half is
  // promoted, from 'pending' or from the keys set aside, so another tab's or an
  // earlier attempt's key is never promoted by mistake.
  async function promote(publicKey) {
    let slot = PENDING;
    let key = await load(PENDING);
    if (publicKey && (!key || await publicOf(key) !== publicKey)) {
      key = null;
      const names = await run('readonly', (store) => store.getAllKeys());
      for (const name of names.filter((n) => typeof n === 'string' && n.startsWith(OLD))) {
        const candidate = await load(name);
        if (candidate && await publicOf(candidate) === publicKey) { key = candidate; slot = name; break; }
      }
    }
    if (!key) throw new Error('no pending key');
    const current = await load(SEAL);
    if (current && await publicOf(current) !== await publicOf(key)) await setAside(SEAL);
    await run('readwrite', (store) => { store.put(key, SEAL); return store.delete(slot); });
  }
  // The vault refused a key, or it no longer matches: set it aside.
  async function discard(slot = PENDING) {
    try { await setAside(slot); } catch (_) { /* nothing to keep */ }
  }
  return { load, loadOld, save, promote, discard, PENDING, SEAL };
})();
