# wa2agent encryption core

wa2agent lets your AI assistant read the WhatsApp chats you choose. This repository holds the part of wa2agent that encrypts those messages before they are stored, and the parts that open them again for you or your assistant.

We publish it so you can check our privacy claim yourself, instead of taking our word for it.

## The claim

> A copy of the stored vault alone can't decrypt your messages.

The connector seals message content to your public key before writing it to disk. Only the matching private key opens it. A customer vault stores that private key only in wrapped form, never in the clear. (Our demo vault for app-directory reviewers is the one exception: it holds only made-up chats and a server-held test key.)

What this does and does not cover is in [LIMITS.md](LIMITS.md). Please read it. It is short, and it is the honest part.

## How a value is sealed

The connector seals each non-empty text, caption, file name, reaction emoji, button data, location name, location address, latitude, longitude and media text separately:

1. Make a fresh X25519 key pair for this one value.
2. Agree a shared secret with your vault's public key (X25519).
3. Derive a 256-bit key: HKDF-SHA256, salt = the fresh public key, info = `wa2agent-e2e-v0`.
4. Encrypt with AES-256-GCM, a random 12-byte nonce, and the message ID as associated data.
5. Store `base64url(fresh public key [32] | nonce [12] | ciphertext + tag)`.

There is no plaintext fallback. Without a valid public key, the connector refuses to store the message at all.

## Where your private key lives

| How you read | Where the private key is |
| --- | --- |
| The reading page in your browser | In this browser's storage for your vault's address, or typed in from the key note you saved. It decrypts in the browser. The stored key can be exported, so anyone with access to that browser profile, including its extensions, could copy it. |
| A local agent with the agent key | With the agent. It decrypts on your machine with `decrypt.mjs` or its own code. |
| Any assistant connected by sign-in (ChatGPT, the Claude app, or a local agent such as Claude Code or Codex connecting by sign-in) | When you press Allow, your browser sends the private key to your vault over HTTPS. The vault stores it wrapped with a secret it never writes to disk; during sign-in the secret is held only in memory, and after that only that assistant's tokens carry it. During that assistant's requests, the vault opens messages for it. If you approve an assistant from a browser that has no key, the vault copies the key from an assistant that is already connected. |

## Files

Each file keeps its name from the service, with its original folder shown here. `vault/` mixes two Go packages: `internal/auth` and `internal/web`.

| Path | Original path | What it does |
| --- | --- | --- |
| `connector/wacli-sealing.patch` | `patches/wacli-sealing.patch` | Seals message fields in the WhatsApp connector before they reach SQLite. A patch to upstream [wacli](https://github.com/openclaw/wacli). Some upstream functions are kept below an early `return nil` so the diff to upstream stays small. |
| `connector/wacli-observability.patch` | `patches/wacli-observability.patch` | Connector status and error reporting for our monitoring, kept free of message content. Applied first. |
| `connector/wacli-presence-touch.patch` | `patches/wacli-presence-touch.patch` | Marks the linked device online for a few seconds, only right after you send a message from another device. |
| `connector/wacli-sending.patch` | `patches/wacli-sending.patch` | Optional sending, off unless switched on for a vault. |
| `connector/wacli-media-text.patch` | `patches/wacli-media-text.patch` | Optional media text (voice-note transcripts, photo and document text), sealed in the same format. Off unless switched on for a vault. |
| `vault/sealkey.go` | `internal/auth/sealkey.go` | Stores and checks your vault's public key. |
| `vault/keylink.go` | `internal/auth/keylink.go` | The one-time key-replacement link. |
| `vault/oauth.go` | `internal/auth/oauth.go` | Sign-in codes and tokens, and the wrapped per-assistant copy of your key. |
| `vault/auth.go` | `internal/auth/auth.go` | How the vault's sign-in database is opened and what it stores. |
| `vault/web_oauth.go` | `internal/web/oauth.go` | The Allow step, and opening sealed values during a signed-in assistant's request. |
| `vault/web_linkmessages.go` | `internal/web/linkmessages.go` | The sealed fields that reading links carry (`sealedFields`). Assistants also get `buttons` and `media_text` (`assistantFields` in `vault/web_oauth.go`). |
| `vault/web_sealkey.go` | `internal/web/sealkey.go` | Key enrollment and key change from the vault page. |
| `browser/keygen.js` | `internal/web/assets/keygen.js` | Makes your key pair in the browser and writes the key note. |
| `browser/keystore.js` | `internal/web/assets/keystore.js` | Keeps your key in the browser's storage for your vault. |
| `browser/connect.js` | `internal/web/assets/connect.js` | Sends your key to your vault when you press Allow. |
| `browser/open.js` | `internal/web/assets/open.js` | The reading page: opens messages in the browser. |
| `browser/decrypt.mjs` | `internal/web/assets/decrypt.mjs` | Opens an export, or a `get_messages` result fetched with the agent key, on your machine. Needs Node 20 or later. |
| `test/sealtest.go` | `internal/sealtest/sealtest.go` | A public test key pair and an opener for tests. The public demo vault also uses this key. Never use it for real messages. |

These files are copied unchanged from the wa2agent service at the commit named in `RELEASE`. They are not a complete, buildable copy of the service. Not published: the route table that decides which requests need the owner's session, the reviewer-vault switch (`reviewerConfig`), and the vault page script that calls the key-change endpoint.

The key-derivation label is `wa2agent-e2e-v0`. It names the sealing format. It does not mean the whole service is end to end: see limits 1 and 3.

## Reporting a problem

Email info@wa2agent.link with "Security" in the subject. We read every report.

## License

MIT. See [LICENSE](LICENSE).
