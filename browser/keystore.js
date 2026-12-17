'use strict';
// Keeps the vault's private key in this browser's storage for this vault.
// The key is imported as an extractable CryptoKey so the assistant connection
// page can read it out and send it to this vault when the owner presses Allow.
const keyStore = (() => {
  const DB = 'wa2agent-vault';
  const STORE = 'keys';
  // 'seal' is the key in use. 'pending' holds a new key until the vault has
  // confirmed it, so neither a lost reply nor a refusal can lose a key.
  const SEAL = 'seal';
  const PENDING = 'pending';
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
  // Saves the 32-byte private key in a slot, replacing what it held, and asks
  // the browser not to clear this site's storage when space runs low. Throws
  // if the key cannot be read back.
  // Import the key as extractable so the assistant connection page can export
  // it and send it to this vault when the owner presses Allow.
  async function save(raw, slot = SEAL) {
    const key = await crypto.subtle.importKey('pkcs8', new Uint8Array([...PKCS8_X25519, ...raw]), { name: 'X25519' }, true, ['deriveBits']);
    await run('readwrite', (store) => store.put(key, slot));
    try {
      if (navigator.storage && navigator.storage.persist) await navigator.storage.persist();
    } catch (_) { /* best effort */ }
    if (!(await load(slot))) throw new Error('key not saved');
  }
  // The vault confirmed the pending key: it becomes the key in use.
  async function promote() {
    const key = await load(PENDING);
    if (!key) throw new Error('no pending key');
    await run('readwrite', (store) => { store.put(key, SEAL); return store.delete(PENDING); });
  }
  // The vault refused the pending key: forget it.
  async function discard(slot = PENDING) {
    try { await run('readwrite', (store) => store.delete(slot)); } catch (_) { /* nothing to keep */ }
  }
  return { load, save, promote, discard, PENDING, SEAL };
})();
