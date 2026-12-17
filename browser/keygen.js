'use strict';
// Creates the vault key pair in this browser. The private key is shown once in
// the key note. When you press Allow to connect an assistant, the browser sends
// the private key to this vault over HTTPS. The vault stores it wrapped for
// that connection.
const PKCS8_X25519 = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20];

function b64u(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function makeKeyPair() {
  const pair = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  if (pkcs8.length !== 48 || PKCS8_X25519.some((byte, i) => pkcs8[i] !== byte)) {
    throw new Error('Unexpected X25519 private key format');
  }
  const raw = pkcs8.slice(-32);
  return {
    raw,
    privateKey: 'wa2k1_' + b64u(raw),
    publicKey: b64u(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))),
  };
}
function keyNote(privateKey, readingPage) {
  return [
    'WhatsApp vault: saved at setup',
    'Key (secret, keep it like a password):',
    privateKey,
    `Reading page: ${readingPage}`,
    'To read messages: open a message link from your vault or from an export email on this reading page, and enter the key when the page asks. The key stays in this browser unless you press Allow to connect an assistant, which sends it to your vault.',
    'Use the key only on this reading page, the connect page of your own vault, or in your own code. Never give it to anyone or paste it anywhere else.',
  ].join('\n');
}
