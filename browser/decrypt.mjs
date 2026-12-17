// Decrypt wa2agent messages locally. Node 20 or later; built-in modules only.
// Usage: WA2_KEY='wa2k1_...' node decrypt.mjs messages.json   (or pipe the JSON on stdin)
// Input: an export email attachment, a GET /api/messages reply, or a
// get_messages tool result. The key is read from the environment, never from
// an argument, and is never sent anywhere: this script makes no network requests.
// Exit codes: 0 all messages opened; 1 the key did not open some or all
// messages; 2 no usable key or input.
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';

const { subtle } = webcrypto;
const PKCS8_X25519 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const INFO = new TextEncoder().encode('wa2agent-e2e-v0');
const MESSAGE_FIELDS = ['text', 'media_caption', 'filename', 'reaction_emoji', 'buttons', 'media_text', 'latitude', 'longitude', 'location_name', 'location_address'];
const LOCATION_FIELDS = ['name', 'address', 'latitude', 'longitude'];

function stop(code, message) {
  console.error(message);
  process.exit(code);
}

const keyText = (process.env.WA2_KEY || '').trim();
if (!/^wa2k1_[A-Za-z0-9_-]{43}$/.test(keyText)) stop(2, 'Set WA2_KEY to your wa2k1_ key.');
let key;
try {
  key = await subtle.importKey('pkcs8', Buffer.concat([PKCS8_X25519, Buffer.from(keyText.slice(6), 'base64url')]), { name: 'X25519' }, false, ['deriveBits']);
} catch {
  stop(2, 'Set WA2_KEY to your wa2k1_ key. This Node version may lack X25519; use Node 20 or later.');
}

let input = '';
try {
  if (process.argv[2]) input = readFileSync(process.argv[2], 'utf8');
  else for await (const chunk of process.stdin) input += chunk;
} catch (e) {
  stop(2, `Could not read the input: ${e.message}`);
}
let payload;
try { payload = JSON.parse(input); } catch { stop(2, 'The input is not JSON. Use an export file, an /api/messages reply or a get_messages result.'); }
// A get_messages result may arrive wrapped in an MCP reply.
for (const inner of [payload?.result?.structuredContent, payload?.structuredContent]) if (inner && Array.isArray(inner.messages)) payload = inner;
if (!payload || !Array.isArray(payload.messages) || !payload.messages.every((m) => m && typeof m.msg_id === 'string')) {
  stop(2, 'Not wa2agent messages. Use an export file, an /api/messages reply or a get_messages result.');
}

// base64url(ephemeral public key 32 | nonce 12 | ciphertext and tag);
// X25519, HKDF-SHA256 (salt: ephemeral key), AES-256-GCM, message ID as associated data.
async function openSealed(msgId, value) {
  const data = Buffer.from(value, 'base64url');
  if (data.length < 60 || data.toString('base64url') !== value) throw new Error('not a sealed value');
  const eph = data.subarray(0, 32);
  const pub = await subtle.importKey('raw', eph, { name: 'X25519' }, false, []);
  const shared = await subtle.deriveBits({ name: 'X25519', public: pub }, key, 256);
  const hkdf = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const aes = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: eph, info: INFO }, hkdf, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const plain = await subtle.decrypt({ name: 'AES-GCM', iv: data.subarray(32, 44), additionalData: new TextEncoder().encode(msgId) }, aes, data.subarray(44));
  return new TextDecoder().decode(plain);
}
let sealed = 0;
let failed = 0;
async function openRecord(record, fields) {
  const out = { ...record, failed: false };
  for (const field of fields) {
    if (typeof record[field] !== 'string' || record[field] === '') continue;
    sealed++;
    try { out[field] = await openSealed(record.msg_id, record[field]); } catch { failed++; out.failed = true; out[field] = null; }
  }
  return out;
}

const messages = [];
for (const m of payload.messages) messages.push(await openRecord(m, MESSAGE_FIELDS));
const locations = new Map();
for (const l of Array.isArray(payload.locations) ? payload.locations : []) {
  if (l && typeof l.msg_id === 'string') locations.set(`${l.chat_jid}\n${l.msg_id}`, await openRecord(l, LOCATION_FIELDS));
}
if (sealed > 0 && failed === sealed) stop(1, 'This key does not open these messages. Check that you used the key from your vault setup note. If the key was replaced, older messages need the old key.');

const names = new Map();
for (const c of Array.isArray(payload.chats) ? payload.chats : payload.chat ? [payload.chat] : []) names.set(c.jid, c.name);
const contacts = new Map((Array.isArray(payload.contacts) ? payload.contacts : []).map((c) => [c.jid, c]));
const when = (ts) => { const d = new Date(Number(ts) * 1000); return isNaN(d) ? '' : d.toISOString().slice(0, 16).replace('T', ' ') + ' UTC'; };
function sender(m) {
  if (m.from_me === 1 || m.from_me === true) return 'You';
  const c = contacts.get(m.sender_jid);
  return m.sender_name || c?.full_name || c?.push_name || String(m.sender_jid || '').split('@')[0] || 'Unknown';
}
function body(m, loc) {
  if (m.failed || loc?.failed) return '(could not be opened)';
  const original = originalBody(m, loc);
  if (!m.media_text) return original;
  return [original, `[Machine-generated ${m.media_text_kind}] ${m.media_text}`].filter(Boolean).join('\n');
}
function originalBody(m, loc) {
  const parts = [m.text || m.reaction_emoji];
  if (!parts[0]) {
    if (m.media_type) parts.push(`[${m.media_type}${m.filename ? ': ' + m.filename : ''}]`);
    if (m.media_caption) parts.push(m.media_caption);
  }
  const { latitude, longitude } = loc || m;
  const coords = latitude != null && longitude != null ? `${latitude}, ${longitude}` : '';
  const name = loc ? loc.name : m.location_name;
  const address = loc ? loc.address : m.location_address;
  parts.push([name, address, coords].filter(Boolean).join(', '));
  return parts.filter(Boolean).join(' ');
}
messages.sort((a, b) => Number(a.ts) - Number(b.ts));
const byChat = new Map();
for (const m of messages) {
  const jid = m.chat_jid || payload.chat?.jid || '';
  if (!byChat.has(jid)) byChat.set(jid, []);
  byChat.get(jid).push(m);
}
for (const [jid, list] of byChat) {
  // Message text is untrusted: drop control characters so it cannot drive the terminal.
  const safe = (text) => String(text).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, '');
  console.log(safe(`== Chat: ${names.get(jid) || list[0].chat_name || jid} ==`));
  for (const m of list) console.log(safe(`[${when(m.ts)}] ${sender(m)}: ${body(m, locations.get(`${m.chat_jid}\n${m.msg_id}`))}`));
}
if (messages.length === 0) console.error('No messages in this input.');
const unopened = messages.filter((m) => m.failed || locations.get(`${m.chat_jid}\n${m.msg_id}`)?.failed).length;
if (unopened > 0) stop(1, `${unopened} message${unopened === 1 ? '' : 's'} could not be opened. It may use a key from before a key change, or it was damaged.`);
