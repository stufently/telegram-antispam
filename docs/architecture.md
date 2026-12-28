# Current architecture

This document describes the runtime that is wired today. Code and tests remain
the source of truth; the milestone documents under `docs/superpowers` preserve
design history and may describe intermediate states.

## Package map

The entry point and dependency wiring live in `cmd/tg-antispam`; business
packages are under `internal`:

| Path | Responsibility |
|---|---|
| `internal/domain` | Dependency-free shared types and enums |
| `internal/telegram` | Telegram adapter, narrow `Port`, live/fake ports, albums, per-chat sequencing |
| `internal/detect` | Normalization and the detection cascade |
| `internal/incident` | Evidence-first moderation state machine |
| `internal/admin` | RBAC-gated admin callback handling |
| `internal/store` | SQLite schema, migrations, serialized writes, repositories |
| `internal/queue` | Outbound priority queue, rate limits, Telegram 429 retry |
| `internal/blocklist` | Fail-open CAS/LOLS snapshots and refresh loop |
| `internal/llm` | Optional fail-open borderline adjudication |
| `internal/watch` | Member identity and reaction watchers |
| `internal/ops`, `internal/selfcheck` | Health, metrics, digest, and rights checks |
| `internal/train` | Idempotent offline Bayes sample import |

## Runtime path

```mermaid
flowchart LR
    TG[Telegram long polling] --> A[Adapter and update dedup]
    A --> I[Chat admission and sender-kind immunity]
    I --> B[Album buffer]
    B --> S[Per-chat sequencer]
    S --> R[Register chat]
    R --> D[Normalize, admin immunity, detection cascade]
    D -->|benign or Bayes-borderline| T[Trust bump and observation log]
    D -->|admin lookup unavailable| Z[Defer, log, no trust]
    D -->|actionable| L[Resolve stored chat lifecycle]
    L --> M[Incident state machine]
    M --> E[Copy evidence and notify admin]
    E --> X[Apply sanction]
    X --> O[Delete original messages]
    E --> Q[Outbound dispatcher]
    X --> Q
    O --> Q
    Q --> API[Telegram Bot API]
    S --> DB[(SQLite WAL)]
    M --> DB
```

The process starts in `cmd/tg-antispam/main.go`: it loads and validates YAML,
opens and migrates SQLite, starts the config watcher, metrics server, outbound
dispatcher, optional blocklist/LLM services, and finally long polling. The bot
uses inline handlers with one polling worker. Handler work that can block is
submitted to a per-chat sequencer, preserving order within a chat while
allowing different chats to progress concurrently.

Admin-card callbacks first enter a separate routing queue, which looks up the
incident's source chat off the polling goroutine. Decisions then join that
source chat's sequencer, behind the original sanction and the entire moderator
command (including its training). A False-positive press during RestrictMember
therefore waits and sees the completed state before undoing it. A failed scope
lookup never falls back to execution on the routing queue; it answers the
press instead ("incident not found" or a retry hint), as does a press dropped by
a full source queue, so a button never spins unanswered. On shutdown the
routing queue drains before the source queues close; its drop/panic counts are
included in the existing job metrics. Captcha callbacks retain their separate
path.

Every outbound `telegram.Port` operation is implemented by
`internal/telegram.LivePort` and submitted to `internal/queue.Dispatcher` (the
client library owns the long-polling transport itself). This includes the
initial `GetMe`, which doubles as the startup token probe and is reused by
rights checks. The dispatcher applies global and
per-chat limits, prioritizes destructive moderation calls, and requeues a
request after Telegram returns HTTP 429. Caller cancellation is combined with
the dispatcher lifecycle context for the actual HTTP attempt.

## Message and incident flow

For a new or edited message, `internal/telegram.Handler`:

1. Persists the Telegram `update_id` dedup marker.
2. Checks the configured chat admission policy and sender-kind immunity.
3. Buffers new media groups for 700 ms or immediately submits a standalone
   message to the chat sequencer. Edits always bypass the album buffer and keep
   their edited flag, so editing one caption never earns new participation trust.
4. Registers a previously unseen chat without overwriting stored lifecycle
   state.
5. Runs the detection hook against the album part that carries text (the
   first one whose text is non-empty, else the first part). Telegram allows an
   album's caption on any of its items and delivers the parts unordered, so
   judging `parts[0]` scored a captionless photo. Exactly one part is judged:
   `Decide` feeds the duplicate/short-message windows as a side effect.
6. Bumps durable trust only for meaningful, non-actionable user messages, and
   never for an edit — otherwise re-editing one message earns trust.
7. For an actionable verdict, resolves the stored enabled/dry-run state and
   sends one incident with sorted message IDs to the state machine. Before
   that, an actionable verdict on an outside-channel sender asks the cached
   `getChat` (shared with the card's chat title) for the chat's
   `linked_chat_id`: the chat's own channel commenting as itself is not an
   automatic forward, so only this lookup tells it from a foreign channel, and
   such a post is dropped instead of banned from its own discussion group. A
   failed or timed-out lookup defers moderation, as an unresolved admin list
   does: no sanction, a "moderation deferred" log line. `/spam` and `/ban`
   refuse the same target, and refuse when the lookup fails.

Incident dedup is durable on `(chat_id, first_message_id)`. The state machine
orders side effects as:

1. atomically insert `pending` and the verdict's audit row;
2. copy evidence messages to the admin chat;
3. send the admin summary and inline buttons, as a reply to the first copied
   message — chats are moderated concurrently, so admin-chat order alone does
   not say which evidence a card belongs to;
4. save the copied message IDs and mark the incident `evidenced`;
5. in live mode, apply the configured sanction (a channel sender is banned
   with `banChatSenderChat`, which has no member to restrict);
6. delete the original message or album — also when the sanction failed, so a
   failed ban does not leave the spam standing; with `delete_mute`, then the
   sender's earlier messages in the chat from the last
   `delete_mute_history_window`, while the sender is untrusted (ids come from
   the in-memory `internal/recent` buffer the handler fills per new message;
   the card announces the count, and a failure is only logged);
7. optionally send a best-effort ephemeral notice;
8. mark the incident `done`.

Dry-run stops after evidence and admin notification. If evidence copying
fails, only a verdict that does not rest on the bot's own judgement may still
be enforced: an externally verifiable one — a CAS/LOLS blocklist hit — or a
moderator's explicit `/spam` or `/ban`, which reach the machine as the
`manual_spam` / `manual_ban` signals. Everything probabilistic (rules,
behavior, Bayes, LLM) stops without acting. Either way the admin chat is told
what happened, because "detected but not acted on" must not be silent, and the
card names an action only when one actually follows. The gate is the signal,
not `Confidence`: every wired detector emits `1.0`, so a confidence threshold
would let everything through.

The manual exception exists because the evidence copy is what lets a HUMAN
check a machine verdict, so requiring it before obeying that same human is
circular. It is not a small gap either: a quiz poll is uncopyable, so `/spam`
on one used to do nothing at all — and nothing could be done afterwards, since
a repeated `/spam` is rejected as already handled and the evidence-failure card
deliberately carries no enforce button.

The same order must also survive arriving SECOND. When the detector recorded
the message first and did not sanction it — its evidence copy failed on a
probabilistic verdict, or the chat was observing, or the verdict was
review-only — the moderator's `/spam` / `/ban` finds the row through the
`(chat_id, message_id)` dedup. Instead of stopping there, the machine claims the
row with one conditional UPDATE that is also the eligibility check
(`store.ClaimManualOverride`), applies the sanction to every recorded part,
rewrites the audit verdict to the moderator's and flips `dry_run` off
(`FinishManualOverride`), and posts a new card. A row that did sanction, or one
whose decision is claimed by the enforce button, is refused as already handled.

Automatic promotion of a review-only incident follows the evidence policy
for new incidents. An LLM verdict can promote a review on an edited-message
update. Other detectors can also promote a review on redelivery, for example
when the author has since been blocklisted. If sending or registering a
replacement card fails before a sanction, the audit retains the current card's
votes. Once the replacement is registered, its votes are saved even if the
sanction fails.

Copying can also fail without failing. `copyMessages` skips messages it cannot
copy — a quiz poll, for instance, whose option texts the detectors do judge —
and returns success regardless, so the id list can come back short or empty. An
empty one is treated exactly like a failed copy (step 2 above never produced
evidence, so the incident does not become `evidenced` and the rules of the
previous paragraph apply). A short one still sanctions — dropping the action
would let one uncopyable part shield the whole album — but the card carries
`evidence INCOMPLETE: copied N of M messages — the part that triggered the
verdict may be missing`. The wording is deliberate: an album is judged on the
single part carrying its text, and the copy result is destination ids with no
mapping back to the sources, so the count is known and the identity of the
missing parts is not.

`evidence_failed` now means a definitive stop with no sanction: a manual or
blocklist verdict that can act without evidence stays `pending` until its action
finishes. Other completed failures before a sanction lands (including notification
or restriction failures that Telegram itself refused) become `not_acted`; a later
moderator command may retry them. A sanction call that failed without a refusal
(timeout, cancelled context) may have been applied, so it becomes
`sanction_unknown`: captcha keeps its hold on the user even when the row is a
dry-run incident, and a moderator may retry the sanction. An applied sanction remains `acted` even if deleting originals fails.
These states are ordinary values in the existing TEXT column; no schema migration
is needed. Rows left `pending`/`evidenced` by a process crash remain conservatively
ambiguous, rather than assuming that Telegram applied nothing.

Both outcomes are logged, and symmetrically: `internal/telegram` writes
`observed` for a message that passed, `internal/incident` writes `enforced`
(with `outcome=succeeded|partial|failed`, since `action_ok` and `deleted`
fail independently and neither landing must not read as a sanction) or
`not enforced` (with `dry_run` / `review_only`, or a `stage=` for an
incident that ended before enforcement) for one that raised an incident. The acted-on line prints signal NAMES only — a detail can hold a
display name, a phrase equal to the whole message, or a newline that would
forge a second line — while the pass line keeps the details that answer "why
did this get through?". Neither prints message text.

The ops server exposes `/healthz` (process liveness, used for readiness),
`/livez` (time since the last successful Telegram round trip, used for
liveness) and `/metrics`. A periodic GetMe feeds `/livez`, because update
traffic cannot: a quiet night in every chat is normal.

## Detection order

`internal/detect.Cascade` normalizes all message text surfaces once, then uses
first-hit-wins ordering:

1. current-admin immunity;
2. global CAS/LOLS blocklist;
3. hard rules (stopwords, links for untrusted users, banned domains and file types);
4. fake-admin detection for untrusted users;
5. duplicate, short-flood, and edit behavior;
6. naive Bayes for untrusted users;
7. optional LLM adjudication in the wiring layer for a Bayes-borderline result.

The file-type facts those rules read (and the LLM line below) are collected by
the adapter from every attachment field that carries them — `document`,
`video`, `animation`, `audio`, `voice`, `live_photo`, and the videos nested
inside `paid_media` — plus the same set on `external_reply`. Which one a file
arrives in is the sender's choice, not a property of the file, so a rule
reading only `document` was bypassed by uploading the same `.apk` as a video;
and `paid_media` needs a walk rather than a nil check, because it is a list
whose video items hold the `file_name` and `mime_type` one level down.

The filename is never kept, and that promise is enforced rather than assumed.
`path.Ext` returns everything after the last dot, so an extension is kept only
when it matches what an extension can look like — and shape alone is not
enough, since the sender picks the shape too: a trailing run of digits passes
any pattern and may be a phone number, so at least one ASCII letter is
required. A MIME type must parse as `type/subtype` once its parameters are cut,
AND its top-level half must be one of the ten in IANA's closed registry;
without that, `t.me/joinchat` is a perfectly well-formed "MIME type". Anything
else is dropped silently. The checks live in the adapter so they cover the
persisted audit row as well as the LLM payload, where an unchecked filename
would otherwise arrive as an authoritative-looking metadata fact — an injection
channel on top of the privacy leak.

Both patterns are narrower than the standards allow, deliberately: extensions
are ASCII-only and at most 12 characters, so `.sqlite-wal` and non-Latin
suffixes are dropped, and each MIME component is capped at 64 characters where
RFC 6838 permits 127. The values lost are type names no rule moderates on and
`MediaKinds` still names the attachment, so the cost is nil and the gain is
that no extra room exists for sender text to travel out labelled as a type. The
subtype is not constrained the same way — that registry is open — so
`text/answer_ham` still passes the boundary; metadata is reported, never
established.

Admin identities use a TTL cache, invalidated on `my_chat_member` updates and
on the `chat_member` updates that actually touch the administrator roster
(ordinary joins and leaves do not drop it). An invalidation issued while a
fetch is in flight wins: that fetch's result is neither cached nor returned,
since it predates a roster change already known to be real. A failed refetch
returns the last good list *and* the error, for a bounded grace window of twice
the TTL. Both halves matter: a stale list is asymmetric evidence. A match on it
proves the sender was an administrator as of the last good lookup — a demotion
would have invalidated the entry — so immunity is granted. Absence proves
nothing, because an administrator promoted during the outage would be missing,
so every other sender is deferred rather than exposed to a punitive detector on
unverified data. A lookup outage therefore suppresses moderation for the chat,
which is the §4 fail-safe working as intended rather than a gap. Concurrent
misses for one chat share a single in-flight request, and a failing refetch
backs off to at most one retry per TTL. Once the list ages past the grace window — or when
there is no cached list at all — the cascade emits a non-actionable
`admin_lookup_unavailable` result, skips every punitive detector, and does not
increment trust. A deferred message is still recorded in every behavioral window, since the
update is already marked seen and will never be reprocessed.

A `chat_member` update then runs a second step in the same per-chat sequencer
job, strictly after the identity watcher records the name. `JoinFromChatMemberUpdated`
treats a non-bot move from left, kicked, or restricted-but-not-a-member into
member (or restricted with `is_member`) as a join, and `watch.Welcomer` may
send an ephemeral greeting. The option is off unless `welcome` is enabled and
has text. It ignores the chat's dry-run flag: the message is a notice, not a
sanction, Telegram shows it only to the joining user, and delivery is not
guaranteed, so nothing else waits on it. Each (chat, user) is greeted once;
someone who already spoke, or who is blocklisted, is skipped; `welcome.max_per_minute`
caps a rolling minute so a join raid cannot fill the outbound queue. The send
is low priority. If Telegram answers with a `message_id` and no
`ephemeral_message_id`, that public copy is deleted and the call returns an
error, so an unhonored ephemeral parameter cannot leave the text in the chat.

The sequencer job only decides the greeting and reserves a rate-limit slot.
The send runs on its own goroutine, so a slow welcome cannot block moderation
for that chat. The reservation stays until the greeting is marked, so a second
join in that gap is not sent. The stamp on the rolling window is still the
moment the send finished.

A join can also be challenged (`captcha`, off unless enabled). This is not an
incident. The bot mutes the joiner (`new`), marks the row `challenged` and
sends an ephemeral button, or a chat message if that fails. The deadline is
rewritten when that prompt is stored, counted from that moment; the deadline
written at insert remains if the prompt never arrives. A press moves the row
to `passing` and then lifts the mute. Only `passed` means the person is known.
If the lift fails, the row stays `passing` and the sweep retries it. Deadlines
live in SQLite. A sweep at startup and every 5s finishes due rows: `kick` bans
then unbans, `keep_muted` leaves the mute, an orphan `new` is released, and
`passing` is lifted. `failing` and `passing` retry on the next sweep. The bot
does not lift a captcha mute when an incident since the challenge started has
an applied or potentially in-flight `delete_mute`, `mute`, or `ban`. Terminal
`evidence_failed`/`not_acted` rows do not count. An active enforce/override claim
also blocks the lift even before the old action or dry-run flag is rewritten.
The verdict's audit row alone is not proof of enforcement. A button challenge
without either saved prompt id is released as an orphan, with the same sanction
check and retries as other fail-open releases. A prompt send tracked in this
process is still in flight and is skipped by the sweep. `cap:` callbacks skip the
admin sequencer. Dry-run, a restricted joiner, a blocklisted id, a chat turned
off mid-challenge, and a prompt that cannot be stored fail open — unless that
mute must stay because of such a sanction. A mute call that got no answer
from Telegram may have landed, so it is released like an orphan. An admin change
cancels the challenge or a release still being retried, and the bot leaves that
mute alone. A mute that lands after the
cancel is counted (`restrict_after_cancel`) and left in place. An explicit
`timeout: 0s` or an empty captcha text or button label is rejected; omitting
those keys uses the default.

A chat that admits people by request can use `captcha.mode: join_request`
instead of the mute. Long polling includes `chat_join_request`. The bot
sends the same `cap:` button to `user_chat_id` and approves the request when
that person presses it. The applicant is not a member yet, so a moderation
sanction is not consulted. `on_fail: kick` declines the request;
`keep_muted` leaves it for the admins, as do a failed prompt, an orphan
`new` row, a `challenged` row whose button was never stored, and a chat
that is off or in dry-run when the deadline passes.
Someone who already passed, or who has trust, is approved without a new
challenge. A blocklisted id is left untouched. An ordinary join in that
chat does not start the button captcha. An admin who approves the request
cancels the row and the private button is deleted. The bot needs
`can_invite_users`.

Link-count limits count occurrences, not unique destination strings. The
normalizer merges overlapping regex and Telegram entity spans (UTF-16 offsets
are converted to byte boundaries), counts hidden `text_link` and scheme-less
`url` entities, and preserves repeated links in separate places. Other message
text surfaces (external-reply quote, poll question/description/options/
explanation, checklist title/tasks, sender tag) are counted independently.
Duplicate and short-message windows count only messages with text the sender
wrote (text, caption, poll or checklist text): the quote and the sender tag
alone would make every captionless photo look like the same message. The deduplicated `Links` list used by
domain rules remains unchanged.

The blocklist checks the atomic in-memory LOLS snapshot first, then a per-user
CAS `/check` endpoint. The snapshot is a sorted full list plus a small sorted
set of accumulated deltas; it is the only copy, and a delta refresh shares the
full list instead of copying it. LOLS publishes the full list about once a day,
so a full refresh is a conditional request: an unchanged list keeps the snapshot
with its deltas, a new one supersedes only the deltas published before its
`Last-Modified` (all of them without that header); the same list sent again supersedes none. A delta's time is its own
`Last-Modified`; one without it lasts until the next successful full refresh. A failed or empty full refresh
keeps the last-good snapshot and is retried after 15 minutes; delta failures leave
it unchanged. CAS requires a Combot API key (`blocklist.cas_api_key` or env
`CAS_API_KEY`, sent as `Authorization: Bearer`); without one the CAS checker
is not built and startup logs that once. CAS caches listed results for 24h and clean results for 6h, with
at most 100000 entries. Each request has a 2s budget and a local 10 requests/s
limit (burst 20); rate-limited checks fail open without waiting. Three
consecutive errors open a breaker for 60s; errors are not cached and never
manufacture a blocklist hit. Valid cached results remain usable while the
breaker is open. Redirects are never followed: a redirect, 404 or 410 means the
URL does not serve the CAS API, so the first such answer pauses checks for 30
minutes, then one probe decides; the reason is logged once until it changes or
CAS recovers. Outcomes are counted in `tg_antispam_cas_check_total{result}` as
`listed`, `clean`, `error`, `endpoint_unavailable`, `rate_limited` or
`breaker_open` (any check skipped by a pause); cache hits and
nonpositive user IDs do not increment it. The snapshot size gauge counts only
LOLS. The cascade, welcome and captcha paths share the same combined source.

The optional stage accepts OpenAI, Anthropic and JEV providers through the same
`llm.Provider` interface. JEV posts a bounded Unicode message and a typed `spam`
question to TypeSafe's System One endpoint, validates a `noul` probability in
[0, 1], and votes spam at or above its configured threshold (default 0.30).
Missing, null, malformed or out-of-range answers count as failures. Response
bodies and transport URLs never enter JEV error logs. Per-chat prompts replace
the question instructions on each call; generative tuning parameters do not
apply. `JEV_TOKEN` overrides the configured credential; Helm can inject it from
`llmSecret.jevKey`. Voting JEV participates in the `any`, `all`, and `consensus`
policies, using the same failure counters and evidence-first incident path.
`consensus` requires unanimous spam for enforcement and routes other outcomes
with a successful spam vote to review. The card and `llm_votes` audit signal
record the voting results and available scores. Under `all` and `consensus`,
a provider response after the context deadline counts as a failure.

`cmd/tg-antispam/llm_stage.go` partitions providers into voters and shadows,
preserving their configuration indices for per-call prompt resolution.
`Judge.AdjudicateEach` returns ordered `Vote` records and the voting verdict;
`Adjudicate` remains the shared-prompt wrapper. `JEV.Score` exposes the validated
probability; its inclusive `Cutoff` is the same threshold used by `Classify`.
After voting completes, `llm.Shadow.Observe` starts a separate timed observation
under the work context. Only voters delay moderation or influence incidents,
training and the existing adjudication/failure counters. The shadow pool holds
up to 8 observations (including report callbacks); a full pool drops a new
observation without calling providers. Provider calls within each observation
run concurrently; reports contain ordered votes, including timeout failures.

Per-call prompt selection is provider chat override, provider prompt, shared
chat override, shared prompt, then built-in defaults, skipping blank values.
An enabled stage requires a voter. A provider with its own prompt must cover
every shared chat override key with a nonblank provider override; validation
rejects missing coverage instead of silently replacing chat exceptions.

`tg_antispam_llm_provider_checks_total{provider,role,result}` records vote/shadow
results (`spam|ham|error`, plus `dropped` for shadows).
`tg_antispam_llm_shadow_agreement_total{provider,voter,shadow}` compares the
voting adjudication with each reported shadow result; all-voter failure is
`voter=error`. Drops have no agreement sample. Shadow logs include chat/message
IDs, provider, both results and the score when available, never message text
or provider errors. Shadows have no path back into the moderation verdict.

The LLM stage is disabled by default, bounded by a timeout, and errors toward
not-spam. No message text is sent to an LLM unless the stage is explicitly enabled.

What that stage is shown is assembled by `llmMessageText` in the wiring layer,
not by the cascade: the message text, one line of the message's own structural
facts (attachment kinds, document extension/MIME, forwarded, inline keyboard),
and — when the message is a reply whose parent carries an attachment — a
second, separately labelled line with that parent's attachment types. The
parent's TEXT is not sent: it is another person's message, and the signal a
carrier/comment pair produces lives in the type of the file, not in its
caption.

Telegram delivers that parent in one of two ways, and `llmMessageText` reads
both. A reply within the chat arrives as `reply_to_message` and reaches the
domain envelope as `domain.Message.ReplyTo`. A reply **across chats** — the
parent lives in a channel or a group the bot is not in — arrives with
`reply_to_message` EMPTY and the parent described in `external_reply`; the
adapter reads its attachment types into the separate
`ExternalReplyMediaKinds` / `ExternalReplyDocumentExtensions` /
`ExternalReplyDocumentMIMETypes` fields. `replyParentFacts` picks whichever of
the two is present (in-chat first, as the richer record) and renders it through
the same `attachmentFacts` helper as the judged message itself, so exactly one
parent line is emitted and the same `.apk` cannot be described in two wordings.

The external parent stays out of `ReplyTo` on purpose. `ReplyTo` is what
`internal/admin` resolves as the TARGET of a moderator's `/spam` and `/ham` —
the message to delete, the author to ban — and an external reply names a
message id in a chat this bot does not moderate; a synthetic parent there would
silently re-aim an admin command outside the chat.

The reply parent's ATTACHMENTS stop at the LLM stage. Neither form of them is
threaded into `detect.Normalize` or `NormalizedMessage`, so no hard rule,
behavioral window or Bayes score can fire on a file the sender did not post —
replying to a malicious file is what a warning looks like, and only the
fail-open, advisory LLM stage is allowed to weigh that context.

Text is the older and narrower exception, and predates the attachment work:
`Normalize` does concatenate `ExternalReplyText` into the blob it judges. That
field is not the parent's message. The adapter fills it only when the parent is
external AND the sender attached a quote (`m.Quote`), i.e. from the excerpt the
REPLIER chose and shipped inside their own message — which is why it is judged
like the rest of their text rather than as someone else's. The parent's own
unquoted text is never read, in either reply form, and neither is an in-chat
parent's text.

The audit row records a verdict, not an outcome: it is written at the pending
stage, before the dry-run gate and before anything is applied. The daily
digest therefore joins each audit row to its incident's `dry_run` (immutable
after insert) and `state`, and reports applied, dry-run, and incomplete
actions as three separate groups rather than one total.

## State and ownership

SQLite runs in WAL mode with foreign keys, a busy timeout, and one serialized
writer goroutine. Concurrent reads use the underlying `sql.DB`. The schema
stores update IDs, chat lifecycle, incident/audit/evidence metadata, trust and
identity state, sample hashes, and Bayes counts. It intentionally does not
persist raw offending message text.

Behavioral windows, the LOLS snapshot, CAS cache, admin-list cache, rate limiters,
and metrics are in memory and are rebuilt on restart. SQLite-backed chat,
incident, trust, identity, and Bayes state survives restart.

Config reload parses and validates a complete candidate before atomically
swapping it; invalid edits leave the previous config active. The handler reads
chat mode, allowlist, and the default for newly registered chats from the live
store. Most constructed components retain the startup snapshot: changes to
detection, action, blocklist, LLM, ops, admin chat, and credentials require a
process restart to take effect.

## Error and shutdown policy

- An admin-list lookup outage defers all message moderation and grants no trust.
- LLM failures return not-spam; LOLS refresh failures retain last-good data,
  and CAS request failures return no hit without caching the error.
- Failure to read a stored chat lifecycle gate fails safe by suppressing live
  moderation.
- Unauthorized admin callbacks are answered but produce no action or learning
  side effect.
- A saturated per-chat sequencer queue drops new work and counts the drop
  rather than blocking the single polling consumer.
- On shutdown, polling and background producers stop first, bounded by their
  own 10s budget. A separate work context keeps the dispatcher alive while
  albums flush, accepted callback routing completes, and source-chat sequencer work drains, under its own 30s deadline
  armed only once the producers are done. After the drain completes—or after
  that deadline cancels remaining work—the dispatcher exits and the database
  closes last.

## Current implementation boundaries

These are useful distinctions between available interfaces/design intent and
what `main` wires today:

- `chats.mode: owners_only` is validated but currently follows the same
  admission path as `auto`; no owner-registration gate is wired.
- Admin buttons are RBAC-gated and are real moderation, not bookkeeping:
  `False positive` and `Lift (no learn)` call Telegram to unban or fully unmute
  (`UnrestrictMember`, not a permissive `RestrictMember`), `Delete evidence`
  deletes the copied messages, and `Confirm spam` / `False positive` /
  `Enforce` train Bayes. Training relabels an existing opposite sample (also for CLI `decide`), and reads the tokens captured at detection time
  and stored with the incident (a promoted incident's replacement card takes
  the edit's tokens once it is registered; `Enforce` keeps them for a later
  `False positive`), so the callback payload carries no evidence
  text and does not need to; `Lift (no learn)` drops those tokens instead of
  feeding them, and withdraws (`store.ForgetSample`) the spam an earlier
  `Enforce` on the same card trained. A review card replaced after an edit is
  claimed as `rev` (`store.ReviewRefreshClaim`), not `enf`, so the captcha does
  not read the replacement as a sanction in flight. Each incident admits one decision, so a press on an old card
  answers "already decided" rather than issuing a fresh unban that might lift a
  later, unrelated sanction. The first press on an old card leaves a later
  sanction in place too (`store.LaterSanction`) and says so. The one thing no button can do is restore deleted
  messages — Telegram offers no such call — and the toast says so.
- The store exposes chat disable and dry-run lifecycle primitives, but there is
  no operator command or HTTP admin surface wired to change them.
- `quarantine`, sender-chat bans, and admin-markup editing exist in domain/port
  surfaces but are not selectable actions in the current configuration path.

Treat these boundaries as explicit work items when changing adjacent behavior;
do not infer that an existing enum or port method is already reachable in
production.
