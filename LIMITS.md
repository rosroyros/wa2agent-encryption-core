# What the encryption does not cover

We would rather you hear the limits from us.

**1. Our server sees new messages as they arrive.** The connector receives each message from WhatsApp in memory and seals it right away. Code running on our server at that moment could read it. Encryption protects what is stored, not the moment of arrival. When media text is on, the media itself is held in memory for up to 15 minutes while its text is made. The same holds for messages you send through an assistant, where sending is switched on: our server sees their text.

**2. Some details stay readable.** Chat names, contact and sender names and numbers, group members, times, message types, media type and file size, edit and delete flags, media MIME type, media-text kind, the live-location flag, quoted senders, and which message replies to or reacts to which are stored in the clear. The service needs them to list and filter chats. The length of each sealed value is also visible. Exports emailed to you carry these readable details too, and pass through email providers. Location coordinates and media file hashes of messages stored before 17 December 2026 are also readable until those messages expire, 30 days after they arrive.

**3. Signed-in assistants open messages on our server.** For ChatGPT, the Claude app and other assistants connected by sign-in, your vault holds a wrapped copy of your key, opened with a secret that the assistant's tokens carry. A copy of the stored vault alone is not enough. But when you press Allow, and on every request from that assistant, our server holds your private key in memory. Code running on our server then could keep it and open every stored message. The tokens also pass through our sign-in server, and the assistant's provider receives the opened messages. Reading in your browser, or with a local agent using the agent key, avoids this.

Every token an assistant was ever given carries the same secret, even an expired one, until you disconnect that assistant. Assistants connected before 17 December 2026 used sign-in codes that carried this secret in a web address. If you think such an address was recorded somewhere, disconnect that assistant to stop its access, and replace your vault key so new messages are sealed to a key that was never exposed.

**4. Your email account is the key to your vault settings.** Signing in to your vault uses your email. Whoever controls that inbox can approve a new assistant, which can then read your chats, and can set a new key for future messages. We try to email you about every new assistant connection, approval and key change. If that email fails, the change still happens. Creating an agent key in your vault does not send an email yet.

**5. An agent can swap in a new key.** An agent holding your vault's agent key can ask for a one-time key replacement link (the `replace_key` tool). The reading page asks before it replaces the key, but that question lives only in the page: code that calls the link's address directly sets a new key at once, and every assistant connection ends. So an agent key that is stolen, or an agent tricked by a message, can take over reading of all new messages without a human step. New messages are sealed to the new key. Older messages still need the old one. We try to email you whenever a link sets a key, including the first one.

**6. Sealing proves secrecy, not origin.** Each sealed value is bound to its message ID, but not to its chat, field, sender or time, so values could be swapped between fields of the same message. Anyone with your public key can seal a value, so a valid seal does not prove our connector wrote it.

**7. A stolen key opens old messages too.** Anyone who gets your private key can open every stored message sealed to it. Ending an assistant connection stops that assistant's access, but new messages are still sealed to the same key. Only replacing your vault key protects new messages from a stolen key, and nothing protects copies already taken.

**8. The pages that handle your key come from our server.** Your browser makes and keeps your key using pages our server sends. A changed page could read that key.

**9. Published code is not proof of what runs.** This repository shows the code at the release in `RELEASE`. It cannot prove our server runs exactly this code.

**10. Operators keep technical access to the server.** We hold the disk encryption keys for each vault and run the server. Disk encryption protects a lost disk, not against us. The per-value sealing above is what keeps stored message content away from a copy of the vault's stored data. A copy taken together with an assistant's token (from a log, memory or swap) can open that assistant's wrapped key, as limit 3 explains. Deleted rows can stay in unused database pages until they are overwritten.

**11. Optional media text uses Google's Gemini.** Media text (voice-note transcripts, photo descriptions and document text) is off unless it is switched on for a vault. When it is on, the vault sends that media to Google's Gemini service to make the text, and Google's terms apply to that request. The text that comes back is sealed to your key like message text.

**12. A copy of the vault also holds your WhatsApp link.** The vault keeps the WhatsApp linked-device session, like any linked device. Someone with a copy of it could act as that linked device until you remove it in WhatsApp (Settings, Linked devices): receive new messages from every chat, not only the ones you selected, see contacts and groups, send as you, and possibly ask your phone for older history. The WhatsApp library's own session database is not covered by our no-plaintext test.
