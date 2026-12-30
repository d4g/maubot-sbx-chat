# maubot-sbx-chat

A [maubot](https://github.com/maubot/maubot) plugin that is the Matrix side of a chat front end for Claude Code sessions in
an agent sandbox. It does three things for one person, the owner: it passes the owner's messages from one control room and
from the end-to-end encrypted session rooms it made to a program that polls for them, it posts that program's answers
(and edits an earlier answer, for a status line), and it makes and archives session rooms on request.

It holds no session state and runs no model or agent. The program behind it is `sbx-chat` on VM 130 of the homelab
(`sbx/sbx-chat.py` in `dag/agent-sandbox`); why this shape and what was rejected is recorded in the homelab repository's
ADR 0027 ("Matrix chat front end for the sessions of the local boxes"). It reuses the pattern of
[maubot-sbx-approval](https://github.com/d4g/maubot-sbx-approval) (ADR 0024).

**Status:** version 0.14.0 (formatted messages, threads in events, redaction, reactions, notices, typing; 0.8.1: one Megolm session per room again, see "A new key when the owner joins"; 0.9.0: the sub-space Admin; 0.10.0: `POST /image`; 0.11.0: polls, `POST /poll`, `POST /poll/end` and the owner's votes as events; 0.12.0: the sub-space Scratch; 0.13.0: replies and votes under another account's event are not passed on, see "A room shared with the approval bot"; 0.14.0: the owner's files, `m.file`, as events), tested off-line (logic, and the HTTP endpoints of the real plugin class against maubot 0.6.0 /
mautrix 0.21.1 with a fake Matrix client, routed as maubot routes them). Not yet run against a real homeserver.

## Design in brief

- **One owner.** The bot account runs with autojoin off. The owner's MXID and the control room's ID are instance config.
  Messages of anyone else are ignored, and so are the owner's replies and votes under another account's event (since
  0.13.0, "A room shared with the approval bot").
- **Which rooms.** The control room, and rooms this account created itself (checked on the room's `m.room.create` event
  after a restart, so the plugin needs no list of rooms). A room the owner invites it to is ignored even if someone joins.
- **Encrypted only.** As in sbx-approval, a message counts only if the server's copy of it is `m.room.encrypted`
  (maubot hands plugins an event without the decryption marker, so the plugin fetches the stored event and decrypts it
  again). Session rooms are created with `m.room.encryption` as initial state.
- **A new key when the owner joins.** The room is created with the owner only invited, and mautrix shares the first Megolm
  session with the joined members, which is the bot alone, and keeps it when the invitation becomes a join. So the plugin
  drops the room's outbound session when the owner joins (`on_member`), and the next message gets a session that includes
  the owner. What the bot sent before the join stays unreadable for the owner. Only a real join counts (0.8.1): a join
  after a join (a profile change) and copies of the same join event, which the homeserver sends along with the owner's
  messages, leave the session alone. Up to 0.8.0 each of them dropped it, so every answer went out under a brand-new
  session whose key arrived milliseconds before it, and Element X showed "Waiting for this message" until the room was
  opened again. The plugin logs `owner joined <room>: group session dropped` when it drops one.
- **The caller always initiates.** The program on VM 130 polls `POST /events` and posts to the other endpoints; no port
  opens there and no Matrix key is stored there.
- **Signed with HMAC**, requests and responses, over a shared secret with timestamp and nonce (the scheme of
  sbx-approval, with the label lines `sbx-chat-request` and `sbx-chat-response`, so a signature for one plugin is
  worthless at the other). The secret never crosses the wire.
- **Images.** An `m.image` of the owner in a session room (not the control room) is accepted when it is an encrypted
  attachment (`content.file`; a plain `url` is refused, since the image would sit unencrypted on the homeserver), PNG, JPEG,
  WebP or GIF, and at most 10 MiB (checked on `info.size` before the download and on the real byte count after). The plugin
  downloads it, decrypts it itself (`mautrix.crypto.attachments.decrypt_attachment`), keeps the bytes in memory (at most 5
  images and files together and 50 MiB, the oldest dropped) and queues an event with `image: {id, mime, size}`; the caller fetches the bytes once
  with `POST /media`. The caption follows the Matrix convention: if `filename` is set and differs from `body`, `body` is the
  caption (space around either makes no difference). Every other message type (`m.audio`, `m.video`, `m.emote`) and every
  refused image or file gets a short `m.notice`; edits and `m.notice` are ignored. The plugin never writes to the caller's host.
- **Files.** An `m.file` of the owner (since 0.14.0) is taken like an image: only in a session room, only as an encrypted
  attachment, at most 10 MiB, in the same memory store and fetched the same way. The event carries `file: {id, name, mime,
  size}` instead of `image`. The plugin does not judge the type: `mime` is what the sender's client claimed
  (`application/octet-stream` if it claimed none, or something that is not 1 to 255 printable ASCII characters without
  spaces), and the caller must check the bytes. `name` is `filename`, else `body`, cut to 255 characters. The text of the
  event is the caption alone, by the same convention as for an image, so a file name is not passed on as a message (a `body` that spells the name another way than `filename` is taken for a caption).
- **No session state in the plugin.** The inbound queue and the store of images and files are in memory (500 messages, 5
  attachments).
- **Nothing site-specific in this repository.** Secret, room and owner live in maubot's instance config.

## API

All under the instance's web path, `<maubot>/_matrix/maubot/plugin/<instance id>/`, all `POST` with a JSON body, because
only path and body are signed and a query string would not be. Every request is signed (below); an unsigned, wrongly
signed, stale or replayed request gets `401` without a signature, and `503` while no secret is set.

| Request | Body | Answer (signed) |
|---|---|---|
| `POST /events` | `{"epoch"?, "after"?, "wait"?}` — the epoch the caller last saw, the last sequence number it processed, seconds to wait for a message (0 to 30) | `200 {"epoch", "events": [{"seq", "room", "text", "event", "image"?, "file"?, "thread"?}, …]}` — everything after `after`; `text` is the caption of an image or a file, possibly empty; `thread` is the event ID of the thread root when the owner wrote the message inside a Matrix thread (see below), absent otherwise; waits until there is something or `wait` ran out |
| `POST /media` | `{"id"}` — the `image.id` or `file.id` of an event | `200 {"mime", "data"}` (base64), **once**: the image or file is removed when served; signed `404` if unknown (served already, dropped, or maubot restarted) |
| `POST /send` | `{"room", "text", "thread"?, "markdown"?, "notice"?}` — text ≤ 30 KiB UTF-8, plain unless `markdown` is `true` (then also sent as HTML, see "Formatted messages"; a non-boolean is `400`); `notice: true` sends an `m.notice` instead of an `m.text` (a non-boolean is `400`); `thread`: the event ID of a message this account sent, then the text is a reply in that message's thread (`m.thread`), as maubot-sbx-approval does for its detail | `201 {"event", "thread"?, "markdown"?, "notice"?}` (`thread`, `markdown: true` and `notice: true` repeated when applied, so a caller can tell that this version knew the field); `202 {"event": null, "held": true, …}` while the owner has not joined a new room (the held text is formatted too when sent); `403` not a room of this plugin; `413`; `502` |
| `POST /edit` | `{"room", "event", "text", "markdown"?}` — replaces an earlier message of this account (`m.replace`); `markdown` as in `/send` | `200 {"event", "markdown"?}` (`markdown: true` repeated when applied) |
| `POST /redact` | `{"room", "event"}` — `event` is an event ID: a string starting with `$`, no whitespace, at most 201 characters (`400` otherwise) | `200 {"redacted": true}` — the event is redacted (its content removed, irreversibly); `403` for the control room and for a room this plugin did not make; `502` when the homeserver refuses (for example the bot lacks the power to redact that event) |
| `POST /react` | `{"room", "event", "key"}` — `event` as for `/redact`; `key` is what the reaction shows (an emoji, say `🔁`): 1 to 32 characters, none a control character (`400` otherwise) | `200 {"event"}` — an `m.reaction` of the bot with `m.relates_to` `rel_type` `m.annotation` was sent; `403` for the control room and for a room this plugin did not make; `502` when the homeserver refuses |
| `POST /typing` | `{"room", "typing", "timeout"?}` — `typing` a JSON boolean; with `true`, `timeout` in milliseconds, 1 to 120000 (`400` otherwise) | `200 {"typing"}` — the bot shows as typing for `timeout` ms, or stops at once with `false`; `403` for a room this plugin did not make; `502` when the homeserver refuses |
| `POST /image` | `{"room", "data", "name"?, "caption"?, "thread"?}` — `data`: a PNG, JPEG or WebP as base64, ≤ 10 MiB (the type is read from the bytes, never taken from the caller; anything else is `400`); `name`: the file name shown, 1 to 80 of `[A-Za-z0-9._-]`, default `image.<type>`; `caption`: text shown with the picture, ≤ 4 KiB; `thread` as for `/send` | `201 {"event", "mime", "width", "height", "thread"?}` — an `m.image` with an end-to-end encrypted attachment (see "Images sent into a room"); `width` and `height` are `null` if the header did not give them; `403` for a room this plugin did not make; `409` while the owner has not joined a new room (not held, send it again); `413`; `502` |
| `POST /room` | `{"name", "space"?}` — name ≤ 80 characters; `space`: `dev`, `orchestrator`, `rp` or `scratch` (else `400`; `scratch` since 0.12.0, an older version refuses it) | `201 {"room", "space"?}` — private, encrypted from creation, the owner invited. With `space`, the room claims that sub-space (`m.space.parent`) and is listed in it (`m.space.child`); `space` is repeated, `null` if the listing failed (the room is made anyway), so a caller can tell that this version knew the field |
| `POST /spaces` | `{}` | `200 {"spaces": {"parent", "dev", "orchestrator", "rp", "scratch", "admin"}}` (room IDs) — missing spaces made, the control room, the `approval_room` and the sub-spaces linked into the parent; `502` |
| `POST /place` | `{"room", "space"}` — the control room or a room this plugin made | `200 {"space"}` — listed in that sub-space unless it is already (no event is sent then); `400` bad space, `403` foreign room, `502` |
| `POST /nick` | `{"room", "name"}` — one line, ≤ 80 characters | `200 {"nick"}` — the bot's own display name in that room (its own member event, avatar kept); `403` for the control room or a foreign room |
| `POST /avatar` | `{"room", "data"}` — a PNG as base64 (≤ 2 MiB), or `""` to remove | `200 {"avatar"}` — uploaded to the homeserver's media repository (**not encrypted**; only the homeserver's admin can delete it) and set as the avatar of the bot's own member event; the name stays. `400` not a PNG; `403` control room or foreign room; `413` |
| `POST /roomicon` | `{"room", "data"}` — a PNG as base64 (≤ 2 MiB) | `200 {"icon": true}` — the room's icon (`m.room.avatar`), uploaded like `/avatar` |
| `POST /archive` | `{"room", "name"}` | `200 {"archived": true}` — renames the room, takes it out of its space, then leaves it; never the control room |
| `POST /poll` | `{"room", "question", "answers"}` — the control room or a room this plugin made; `question` non-blank, ≤ 4 KiB; `answers` 2 to 20 distinct labels, each 1 to 200 characters without control characters | `201 {"event", "answers"}` — a poll (see "Polls"); `answers` are the answer ids, `"1"` to `"<n>"` in the order given; `403` foreign room; `409` while the owner has not joined a new room (not held); `413`; `502` |
| `POST /poll/end` | `{"room", "event", "text"}` — `event` the poll's event ID | `200 {"event"}` — the poll is closed with `text` as its closing line; `403` foreign room; `502` |

**Threads in events.** An event carries `thread` when the decrypted content of the owner's text, image or file message has
`m.relates_to` with `rel_type` `m.thread` and a string `event_id`: that ID is the thread root. A thread reply also carries a
fallback `m.in_reply_to` (Matrix spec, "Threading": `is_falling_back`), but only `rel_type == m.thread` counts; a plain reply
(`m.in_reply_to` alone) is not in a thread and has no `thread` field. Edits (`m.replace`) are still dropped.

**A room shared with the approval bot** (since 0.13.0, agent-sandbox #613). The control room may hold the account of
[maubot-sbx-approval](https://github.com/d4g/maubot-sbx-approval) too, which asks its questions there and takes the
owner's code of a strict approval as a reply in the thread of its question. Such a reply, and a vote on that bot's poll,
concern the other bot only, so this plugin passes on:
- a message in a thread only if the thread's root was sent by this plugin's account or by the owner (a turn's steps hang
  under the owner's own message, the detail of a command under this account's line), and a plain reply (`m.in_reply_to`
  alone) only if the message it answers was;
- a vote only if its poll was sent by this plugin's account.

The sender is read from the server's copy of the answered message or the poll (one request per reply or vote, so it holds across a
restart). Another sender: dropped and logged, without a notice, because the message was meant for the other bot. A message or
poll that cannot be read: refused with a notice ("Message ignored: the message it answers could not be checked.", "Vote
ignored: its poll could not be checked."), never passed on unchecked. A message that answers nothing is not affected.

**Formatted messages.** `/send` and `/edit` with `"markdown": true` send `body` as the raw text and add `format`
`org.matrix.custom.html` and a `formatted_body` made by `core.markdown_html` (Matrix spec, `m.room.message` msgtypes: `body` is
the plain version, `formatted_body` the HTML). For `/edit`, `m.new_content` and the outer fallback content both carry them (the
outer text has `* ` in front, as before). The text is HTML-escaped **first** (`html.escape`, quotes included), and only then are
markers turned into tags, so every tag in the result is one the converter wrote and nothing typed by the author (`<script>`,
`<img onerror=…>`, attributes) can become markup, wherever it sits (inside emphasis, inside code). Converted, closed spans only:

| Input | Output |
|---|---|
| fence of three backticks, optional language word, line break, code, closing fence | `<pre><code class="language-x">…</code></pre>`; the class only if the word matches `[A-Za-z0-9_+-]{1,20}`, else no class; nothing inside is converted, newlines stay |
| `` `x` `` | `<code>x</code>`, nothing inside is converted |
| `**x**` | `<strong>x</strong>` |
| `*x*`, `_x_` | `<em>x</em>`; opening needs a non-space after it, closing a non-space before it, and neither touches a word character outside, so `snake_case` and `2 * 3 * 4` stay text |
| newline | `<br>` outside fenced blocks |

An unclosed marker stays literal. Spans are cut out one at a time, so overlapping markers (`**a *b** c*`) never make misnested
tags. No links, no other tags, no attributes except that class; every tag used is on the spec's recommended list for clients
(`pre`, `code`, `strong`, `em`, `br`; `class` on `code` only when it starts with `language-`).

**Redaction.** `/redact` sends a Matrix redaction (`PUT /rooms/{roomId}/redact/{eventId}/{txnId}`, mautrix `client.redact`)
for one event. Limits: only rooms this plugin made (the same check as every other room endpoint) and never the control room.
Whether the homeserver accepts it is the homeserver's rule (the sender may redact their own events, others need the room's
redact power level); a refusal comes back as the signed `502`. Not checked against a real server.

**Reactions.** `/react` sends an `m.reaction` event with `m.relates_to` = `{rel_type: m.annotation, event_id, key}` through the
bot's client, so it is encrypted like every other event of an encrypted session room. Whether the owner's Matrix client shows an
encrypted reaction is **not verified** (clients themselves send reactions unencrypted); not checked against a real server. The
caller is `sbx-chat` (the `!fallback` replacement puts `🔁` on the new answer); a plugin older than 0.7.0 lacks the route, which
the caller notes once and goes on without the reaction.

**Notices.** `notice: true` on `/send` sends `msgtype` `m.notice`: clients show it dimmed, and the default push rule
`.m.rule.suppress_notices` never notifies for it. A held notice (owner not joined yet) stays a notice when it is sent. The
caller is `sbx-chat`, for the model switch and the end line of a turn; a plugin older than 0.8.0 ignores the field and
does not repeat it, so the text arrived as a plain message.

**Images sent into a room.** `/image` (since 0.10.0) sends a picture the caller made, for `sbx-chat` the images of a
roleplay scene from ComfyUI and, in the control room (since 0.16.0; `403` before), a QR code. The rooms are end-to-end encrypted, so the picture goes the way a client sends one: the
plugin encrypts the bytes (AES-CTR with a fresh key, mautrix `mautrix.crypto.attachments.encrypt_attachment`), uploads only the
ciphertext to the homeserver's media repository (as `application/octet-stream`, without a file name), and puts the key, IV and
hash into the `file` object of the `m.image` event, which is itself encrypted like every message of the room. The homeserver
thus holds bytes it cannot read; like every upload they stay there until its admin deletes them. This differs from `/avatar`
and `/roomicon`, whose pictures Matrix can only store unencrypted. `info` carries the type, the size and, read from the
image header, width and height, so a client can lay the picture out before it has loaded it. With a `caption`, `body` is the
caption and `filename` the name (the same convention the plugin reads on the owner's images). An image is never held for the
owner's join, unlike a text: the answer is a `409`, signed since 0.15.0, and the caller sends it again. Tested off-line with a fake client (the
uploaded bytes decrypt to the picture); how Element shows it is **not verified** against a real server. A plugin older than
0.10.0 lacks the route, so maubot answers `404` itself, unsigned.

**Typing.** `/typing` sets the bot's typing notification (`PUT /_matrix/client/v3/rooms/{roomId}/typing/{userId}`, mautrix
`client.set_typing(room, timeout)`, 0 = stopped). Per the spec (v1.12, "Typing Notifications") it is ephemeral: no
timeline event, nothing to edit or redact, it ends by itself when the timeout runs out, and it is scoped to the room (there
is no thread field). The spec recommends refreshing it every 20 to 30 seconds; `sbx-chat` shows it while a turn runs
instead of an edited status message (Element X showed those edits late). How clients show a bot's typing is not checked.

**Polls.** Since 0.11.0, so that `sbx-chat` can ask the owner to pick one of several options (an ambiguous command, a
missing value) instead of a numbered list (agent-sandbox issue #111, homelab ADR 0039 §0a). Built as
[maubot-sbx-approval](https://github.com/d4g/maubot-sbx-approval) builds its questions, with the unstable MSC3381 event
types it uses and that Element answers today: `/poll` sends an `org.matrix.msc3381.poll.start`, `kind`
`org.matrix.msc3381.poll.disclosed`, `max_selections` 1, the question and each answer as `org.matrix.msc1767.text`, and a
plain fallback `body` with the numbered answers for clients without polls. `/poll/end` sends an
`org.matrix.msc3381.poll.end` with an `m.reference` to the poll. The plugin keeps no record of its polls. A vote of the owner
(an `org.matrix.msc3381.poll.response` in a room of this plugin) is queued like a message, as an event with `text` `""` and
`poll: {"event": <the poll's event ID>, "answers": [<answer ids>]}`; a changed vote is a new event, and an empty `answers` is
a vote taken back. Only votes on this account's own polls are passed on (see "A room shared with the approval bot");
matching a vote to its poll, ignoring votes on polls it closed, and ending the poll are the caller's job.
A vote counts only if it arrived encrypted, checked on the `mautrix` marker as sbx-approval checks it: unlike an
`m.room.message`, a poll response reaches the plugin as mautrix's decrypted `GenericEvent` with that marker, because maubot
rewraps only message events. MSC3381 caps a poll at 20 answers, so a caller with a "cancel" answer has 19 for its options.
Not run against a real homeserver yet; the approval plugin's polls, built the same way, work in Element.

**Events and restarts.** The caller confirms by sending the last sequence number it processed, so a lost answer only
repeats messages. Every start of the plugin makes a new random `epoch`; a caller that sends another epoch gets all queued
messages and must start counting again, so a maubot restart cannot leave it waiting for sequence numbers that never come.
Messages, images and files not fetched before a restart are lost; the caller says so in the room. Messages over 16 KiB are not queued, nor is an image or a file whose caption is longer; the owner gets a notice.

**Signature.** Headers `X-Sbx-Time` (Unix seconds), `X-Sbx-Nonce` (16 to 64 of `[A-Za-z0-9_-]`, fresh per request) and
`X-Sbx-Mac`, the hex HMAC-SHA256 with the shared secret over these lines joined by `\n`:

```text
sbx-chat-request
<METHOD>
<path below the instance, e.g. /send — maubot strips /_matrix/maubot/plugin/<instance> before the plugin sees it>
<X-Sbx-Time>
<X-Sbx-Nonce>
<hex SHA-256 of the body>
```

Requests more than 60 s off the plugin's clock, or with a nonce seen in the last 120 s, are refused. A signed answer
carries `X-Sbx-Mac` over `sbx-chat-response`, the request's nonce, the status code and the body's SHA-256, joined the same
way; a caller must check it before it trusts the answer. `core.sign_request` and `core.check_response` are the reference.

## Spaces

The owner's room list stays ordered by Matrix spaces, which the plugin makes itself on the first `/spaces` (the caller sends it when it
starts), or the first time a room is placed (`/room` with `space`, or `/place`): a parent space "Agent sandbox" with the sub-spaces "Dev", "Orchestrator", "RP" and "Scratch" for the session rooms and "Admin" for the
control room and the `approval_room` (since 0.9.0; before, those two sat in the parent, and the next start moves them, and the rp
space was called "Rollenspiel", which the next start renames: a space whose name differs from the plugin's is renamed). They are private (invite only, not in the directory), **not
encrypted** (a space carries only names and links, which the owner's own homeserver sees anyway), and the owner is invited
with power level 100 next to the bot so the owner can move rooms by hand. Their IDs are saved with the instance config
(`spaces.*`, `self.config.save()`) right after each is made, so a restart never makes a second copy. A space the owner
deletes is not noticed; empty its key to have a new one made. Linking is best effort and never fails a request.

## Configuration

Per instance in the maubot UI ([`base-config.yaml`](base-config.yaml)): `owner`, `room_id` (control room), `secret` (≥ 32
characters). `approval_room` (optional: the room of
maubot-sbx-approval, put into the space Admin; empty, or equal to `room_id`, when the approval bot asks in the control
room, which is then linked once. A room that was the `approval_room` before stays linked in Admin until the owner removes
it there by hand). `spaces.parent`, `spaces.dev`, `spaces.orchestrator`, `spaces.rp`, `spaces.scratch` are filled
by the plugin itself (see below); leave them empty. The instance id is part of the URL the caller uses; the homelab uses `chat`.

## Tests

```bash
uv run --no-project --managed-python --python 3.13 --with maubot==0.6.0 --with pytest --with pytest-aiohttp \
  --with unpaddedbase64 --with pycryptodome pytest tests
```

`tests/test_core.py` needs only pytest; `tests/test_web.py` is skipped without maubot. The image and file tests need `unpaddedbase64` and
`pycryptodome` (what `mautrix.crypto.attachments` imports); `tests/conftest.py` stands in for the package `mautrix.crypto` when
python-olm is missing, since only the attachment submodule is used. On the real maubot both packages come with its encryption
support, since the bot's account is end-to-end encrypted.

## Deployment

Built on NixOS with `buildMaubotPlugin` and `fetchFromGitHub`, **pinned to a commit hash**; a change here runs only after the
pin is changed on the host. `pname` and `version` must equal `id` and `version` in [`maubot.yaml`](maubot.yaml):

```nix
sbxChat = config.services.maubot.package.plugins.buildMaubotPlugin {
  pname = "rocks.dag.sbx-chat";
  version = "0.8.1";
  src = pkgs.fetchFromGitHub {
    owner = "d4g";
    repo = "maubot-sbx-chat";
    rev = "<commit>";
    hash = "<hash from the first failing build>";
  };
};
```

## License

[Unlicense](LICENSE) — public domain.
