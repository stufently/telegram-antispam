# Changelog

Notable changes to `tg-antispam`. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
released versions match the Helm chart's `appVersion` (see `AGENTS.md`, "Change patterns").

Entries start life under **Unreleased** and are moved under a version heading when
`Chart.appVersion` is bumped and a `v*` tag is pushed.

## [Unreleased]

### Fixed

- Captcha: when the answer to the joiner's mute is lost, the mute is lifted.
  It has no end date and the joiner had no button to press. A change an admin
  makes to the member now also cancels a lift that is being retried or is
  waiting in the outgoing queue, also after the button was pressed. So does a
  sanction the bot applies meanwhile, which a retried kick no longer lifts either.
- `False positive` and `Lift` on an old card no longer lift a later captcha mute.

## [0.29.3] - 2026-12-28

### Fixed

- Bans received from the hourly LOLS delta no longer disappear at the next full
  refresh. LOLS publishes the full list about once a day while the bot re-reads
  it every `blocklist.full_refresh` (6h), so each re-read of the same list
  dropped the bans added since. A delta now stays until a full list published
  after it arrives. An unchanged list (HTTP 304) is no longer downloaded: about
  125 MB instead of 500 MB a day.
- A failed full LOLS refresh is retried after 15 minutes instead of a whole
  `full_refresh`. A bot started during a LOLS outage used to run for 6 hours
  with little more than the hourly deltas.
- Short-message and duplicate flood count each channel separately. Telegram
  gives all channels posting in a group one service user id, so messages of
  unrelated channels added up and the last one could be banned.
- `False positive` and `Lift` on an old card no longer lift a sanction the bot
  applied to the same author later for another message. The reply names the card that still holds; lifting that one frees the
  author, unless it was confirmed as spam: then lift the restriction by hand.
  A restriction an admin set by hand in Telegram is still not recognized.
- The unknown-subcommand error lists `gibberish-report` too.

### Changed

- A Telegram rate limit (429) is logged with its wait, which holds back every
  outbound call.

## [0.29.2] - 2026-12-24

### Fixed

- Refreshing the LOLS list no longer gets the pod OOM-killed. The list has
  grown to about 11.4M ids (91 MB in memory) and the bot kept two copies of it
  while building two more on every hourly delta. It now keeps one copy, a delta
  refresh no longer copies it, and a full refresh sorts the downloaded list in
  place. Peak memory of repeated refreshes at that size fell from about 890 MB
  to 490 MB. Lookups and the last-good behavior on failures are unchanged.

### Added

- Helm chart: `goMemLimit` sets `GOMEMLIMIT` for the bot (default `430MiB`,
  paired with the default 512Mi memory limit). If you set your own
  `resources.limits.memory`, set `goMemLimit` about 15% below it.

## [0.29.1] - 2026-12-23

### Fixed

- CAS checks no longer follow redirects. `api.cas.chat/check` started
  answering 302 to a combot.org page that is a 404, and no replacement address
  is documented. A redirect, 404 or 410 now suspends CAS checks at once and
  probes again every 30 minutes, so they resume by themselves when the API is
  back. The reason is logged once ("CAS check suspended ... redirect 302")
  and counted as
  `tg_antispam_cas_check_total{result="endpoint_unavailable"}` instead of
  `error`. LOLS and every other detector are unaffected.
- After any CAS pause exactly one probe goes out, a late answer to an older
  request no longer lifts the pause, and a CAS network error in the log no
  longer quotes the request or the reply, so no checked user ID gets there.
- Build with Go 1.27.5 (GO-2026-7038 in `encoding/json`; GO-2026-7049, -7051
  and -7052 in `net/http`, flagged by govulncheck).

## [0.29.0] - 2026-12-10

### Changed

- JEV photo shadow: the `jev_image` audit detail now records the caption
  length (`caption=N`, runes; 0 = no caption). The shadow already covered
  photos whose caption is shorter than `media_caption_min_len`, since that
  stage raises the review card; the length now tells them apart from
  captionless ones. `tg-antispam jev-report` prints a `caption` column (`-`
  for cards labelled before this release) and `caption none / short / not
  recorded` buckets. The card line and the verdict are unchanged. Rolling
  back to 0.28.x leaves cards with a caption of 2+ characters out of that
  version's `jev-report` (its parser reads `caption=N` as a probability).
- `detection.media_shadow.enabled` with `media_caption_min_len` unset (0) now
  turns the captionless-media stage on at 20 characters instead of failing
  validation; an explicit value is kept, a negative one is still rejected.

## [0.28.0] - 2026-12-10

### Added

- JEV gibberish shadow (idea from umputun/tg-spam #468):
  `llm.providers[].gibberish_shadow_threshold` on the voting JEV provider asks
  "is this random keyboard mashing?" in the same call. Label only: the card
  line `JEV gibberish (shadow, no effect)` and the audit signal
  `jev_gibberish`; it never votes. Answers are kept 30 days (ids and a
  probability), counted in `tg_antispam_jev_gibberish_shadow_total`, and
  compared with outcomes by `tg-antispam gibberish-report`.

### Fixed

- **False positive** and **Lift (no learn)** after **Enforce** withdraw the
  spam Enforce trained also when the card's tokens are gone: pruned after
  `ops.incident_token_retention` or replaced by an edit. Enforce now keeps a
  snapshot of the tokens it trained (table `enforced_tokens`, not pruned,
  deleted by the final decision); on upgrade it is filled for incidents
  enforced and not yet decided whose tokens are still stored.

## [0.27.3] - 2026-12-06

### Changed

- Unreviewed incidents keep their captured tokens for 90 days instead of 30,
  so a late **Confirm spam** / **False positive** press still trains Bayes.
  The window is now `ops.incident_token_retention` (default `2160h`, read at
  startup; a non-positive value falls back to the default).

## [0.27.2] - 2026-12-05

### Fixed

- Replacing a review card after an edit no longer holds the moderator
  sanction claim. A captcha answered during the replacement used to read it
  as a sanction in flight, cancel itself and leave the newcomer muted.
- **Lift (no learn)** after **Enforce** removes the spam sample Enforce
  trained. The Bayes corpus used to keep it.
- An edit or `/spam` on a later part of an album joins the album's incident.
  It used to raise a second incident with its own card and decision while the
  first card kept the old caption.

## [0.27.1] - 2026-12-05

### Fixed

- **False positive** after **Enforce** relabels the spam sample Enforce
  trained as ham. Enforce used to drop the incident's tokens, so the spam
  stayed learned and the false positive trained nothing.
- An edited message that the LLM sends to review again replaces the open
  review card with fresh evidence and the new votes. The edit used to be
  dropped as a duplicate, so the moderator never saw a photo's new caption.
- A promoted or replaced card stores the edit's tokens only after it is
  registered. A failed replacement used to leave the edit's tokens on the old
  card, whose **False positive** then trained ham on text it never showed.

### Changed

- `AGENTS.md` is cut to short rules; full invariant wording and rationale
  moved to `docs/invariants.md`, operational details to `OPERATIONS.md`, the
  package map to `docs/architecture.md`.

## [0.27.0] - 2026-12-04

### Added

- `llm.policy: consensus` acts on unanimous spam and sends other results
  with a successful spam vote to moderator review.
- LLM incident cards show provider votes and available scores. The audit
  records them in `llm_votes` under every voting policy.
- `tg_antispam_llm_checks_total` records split consensus outcomes as `review`.

### Changed

- **False positive** raises the author's trust count to the configured
  threshold in the source chat and records the grant as `trust_granted`.

### Fixed

- `consensus` and `all` count votes returned after the deadline as failures.
- A new LLM verdict can promote a review card after a message edit. Other
  detectors, including the blocklist, can still promote it on redelivery.
- Audit votes stay with the current review card if sending or registering a
  replacement fails before enforcement. The replacement's votes are recorded
  once its card is registered, even if the sanction fails.

## [0.26.0] - 2026-11-23

### Changed

- `llm.reasoning_effort` unset now sends `medium` to OpenAI reasoning models
  (o1/o3/o4, gpt-5, gpt-6) instead of omitting the key, so they no longer run
  on the API's own default. Not sent when `llm.temperature` is set, nor to
  other models or the gpt-5 `-chat`/search variants (they reject it). Set
  `none` to keep the old behaviour of omitting it.

## [0.25.0] - 2026-11-21

### Added

- `detection.media_shadow` (off by default): the review card of a captionless
  photo gets a label with JEV's reading of the picture — advertising or earnings
  offer, contact / link / QR code, ordinary picture — as probabilities, and the
  same numbers are stored as the `jev_image` signal in the audit row. Label only:
  the verdict stays review-only, and any failure leaves the card unchanged. The
  photo is sent to TypeSafe, an external service.
- `jev-report` subcommand: the labelled cards with their scores and the
  moderators' decisions, plus agreement per score bucket.

## [0.24.1] - 2026-11-20

### Changed

- The JEV provider's default model is now `jev-latest` (the provider's alias
  for its newest release) instead of the pinned `jev-1.13.0`, so new JEV
  releases arrive without a config change. Scores may shift with a release;
  set `model` to a concrete version to keep decisions repeatable.

## [0.24.0] - 2026-11-14

### Added

- `delete_mute` also deletes the sender's earlier messages in the same chat
  from the last `delete_mute_history_window` (default `1h`, `0s` disables),
  but only while the sender is untrusted (the same trust count the cascade
  uses; an unreadable count deletes nothing). A spammer whose first message
  passed and whose second was caught used to leave the first one standing;
  `ban` already removed it through Telegram's revoke. Message ids are kept in
  memory per (chat, sender), without text, and a restart forgets them. The
  admin card says how many earlier messages go, the `enforced` log line
  carries `prior_deleted=N/M`, and a failed cleanup never fails the incident.
  The window is measured by Telegram's send time, so a backlog processed
  after a restart does not look fresh. A moderator's `/spam` or `/ban`
  override of an unsanctioned incident cleans up too; the admin-chat Enforce
  button does not (the press can come hours later, and its reply cannot
  report a count).
- One `llm verdict: chat=… msg=… votes=[provider=spam|ham|error …] result=…`
  log line per message adjudicated by the LLM stage, without the message
  text, so "why did this pass?" can be answered for the LLM stage too.

### Security

- Build with Go 1.27.4 (GO-2026-6859 in `net/http`, flagged by govulncheck).

## [0.23.4] - 2026-11-10

### Fixed

- The captionless-media review (`media_caption_min_len`) measures a poll's or
  checklist's own text, as the text detectors already do since 0.23.2. Every
  poll and checklist used to count as captionless however long its question
  or tasks, and each one cost a review card in the admin chat.
- An actionable verdict on a channel sender whose linked-channel lookup
  (`getChat`) fails or times out is now deferred, as an unresolved admin list
  already is: no ban, no deletion, a `moderation deferred: linked channel
  lookup unavailable` log line. It used to be moderated as an outside
  channel, which could ban the chat's own channel from its discussion group.
  User senders are unaffected.

## [0.23.3] - 2026-11-04

### Added

- `llm.reasoning_effort` (opt-in, unset by default) is sent to OpenAI
  providers as `reasoning_effort`: `low`/`medium`/`high` verbatim, `off` as
  the API's `none` (no thinking on models that accept it); unset or `none`
  omits the key. Unknown values are rejected at startup (umputun/tg-spam #467).

## [0.23.2] - 2026-11-03

### Fixed

- Polls and checklists are checked by their whole text: a poll's question,
  description and explanation (previously only its options) and a checklist's
  title and tasks now reach the rules, Bayes and the LLM, each piece with
  its own entities (hidden `text_link` URLs, scheme-less links). A checklist used to arrive as an
  empty message (umputun/tg-spam #477).
- Duplicate and short-message flood count only messages with text the sender
  wrote. A captionless photo from a member with a sender tag, or a sticker
  under the same quoted post, used to normalize to the same text every time
  and could reach `duplicate_flood` (umputun/tg-spam #472). Short-message
  flood measures that text's length, so a long checklist is not "short".
- The chat's own linked channel commenting as itself (not an automatic
  forward) is no longer moderated as an outside channel: an actionable
  verdict on a channel sender checks the chat's `linked_chat_id` (cached
  `getChat`) and drops the message instead of banning the channel from its
  own discussion group; `/spam` and `/ban` refuse it (umputun/tg-spam #457).
- OpenAI reasoning models (o1/o3/o4, gpt-5, gpt-6) get a configured
  `max_tokens` as `max_completion_tokens`; they reject `max_tokens`, so every
  call failed open (umputun/tg-spam #467).

## [0.23.1] - 2026-11-03

### Fixed

- CAS checks: CAS now rejects keyless `/check` requests with 401 ("API key
  required"), so every check failed and tripped the breaker. New
  `blocklist.cas_api_key` (env `CAS_API_KEY` overrides it) is sent as
  `Authorization: Bearer`. Without a key the CAS check is skipped and logged
  once at startup instead of failing on every user; a 401 is logged as an API
  key problem. Helm: `casSecret.name`/`casSecret.key` map a Secret key to
  `CAS_API_KEY`.

## [0.23.0] - 2026-11-02

### Added

- JEV provider settings `criteria_spam`, `criteria_ham` and per-chat
  `criteria_overrides`: they fill the typed question's criteria (what counts as
  spam / legitimate), so `prompt` can be a short question as in umputun/tg-spam.
  Both or neither; with criteria set, every chat with a prompt override must
  have a criteria override. Omitted keeps the previous criteria that defer to
  the prompt.

## [0.22.0] - 2026-10-21

### Added

- Asynchronous shadow LLM providers (`shadow: true`) observe the same messages
  without affecting moderation, incidents, training or existing LLM counters.
  Observations have a separate timeout and a bounded pool; excess work is dropped.
- Per-provider `prompt` and `prompt_overrides`, with validation that a provider's
  own prompt preserves every shared chat exception through an explicit override.
- Provider results in `tg_antispam_llm_provider_checks_total{provider,role,result}`
  and shadow comparison in `tg_antispam_llm_shadow_agreement_total{provider,voter,shadow}`;
  shadow logs include the JEV score without message text or provider errors.

### Fixed

- A sanction call that failed without Telegram refusing it (timeout, cancelled
  context, lost connection) is no longer recorded as `not_acted`: it may have
  been applied, so the incident becomes `sanction_unknown` — captcha leaves the
  mute alone (also for a manual enforce of a dry-run incident) and a moderator
  can re-apply it. Only Telegram's own error response marks it `not_acted`,
  and a refused retry does not overwrite an earlier unknown outcome. False
  positive and Lift lift a `sanction_unknown` sanction instead of settling the
  incident without a Telegram call; since only the last attempted action is
  recorded, they lift both a possible ban and a possible mute.
- A late failure (such as the final state write of a dry-run incident) no
  longer rewrites an observed incident as `not_acted`.
- Enforce that deleted the message but failed the sanction no longer records
  the decision or trains Bayes; the claim is released and the retry does both.
- Admin-card presses are always answered: a press dropped by a full source-chat
  queue answers "busy", an unknown incident "incident not found", and lookup,
  authorization or action errors answer with a retry hint instead of leaving
  the button spinning.
- Link counting no longer builds a per-character offset table for messages
  whose entities include no link.

## [0.21.1] - 2026-10-20

### Fixed

- Album-caption edits now reach edit detection and cannot increase trust.
- Admin-card callbacks run after moderation and command training in the source
  chat's queue, so an early False positive reliably undoes the applied sanction.
  Callback routing drains before those queues close during shutdown.
- False positive, confirmation and CLI `decide` relabel earlier Bayes samples
  instead of retaining the same tokenized sample in both classes, preserving
  the configured training origin.
- Orphaned button captchas with no saved prompt release the captcha mute instead
  of kicking the user; in-flight prompts and real sanctions remain protected.
- Captcha no longer treats a terminal evidence failure or failed moderation
  attempt as an applied sanction. Failed attempts use `not_acted`, remain
  manually retryable, and in-flight enforcement still protects its mute.
  A failed sanction releases the enforce claim even if message deletion succeeded.
- Moderator commands protect anonymous administrators and linked-channel posts,
  including Telegram's technical sender identities.
- Link limits count hidden/entity links and repeated occurrences correctly,
  without double-counting overlapping `https://t.me/...` matches.

## [0.21.0] - 2026-10-20

### Added

- Opt-in JEV (TypeSafe) provider for the existing LLM stage, alone or in
  `any`/`all` consensus with OpenAI and Anthropic. Supports a configurable
  probability threshold, Unicode request bound and per-chat instructions.
  Invalid answers and API failures are observable provider failures and fail
  open. Configure `kind: jev` and supply `JEV_TOKEN`; Helm exposes
  `llmSecret.jevKey`. The stage remains disabled by default.

### Changed

- Build with Go 1.27.3 (minimum Go 1.27), including Docker and release CI.
  Update golangci-lint to 2.15.0 and Go dependencies, including SQLite 1.60.1,
  x/text 0.43.0 and x/time 0.16.0.

## [0.20.0] - 2026-10-05

### Changed

- CAS now checks users individually through `/check`, with a 24h positive /
  6h negative cache, a 2s request timeout and a local 10 requests/s limit
  (burst 20). Checks fail open on errors; three consecutive errors pause
  requests for 60s. Outcomes are counted by
  `tg_antispam_cas_check_total{result}`. LOLS remains a scheduled snapshot
  and is checked first.
- CAS checks share the shutdown drain deadline: once it expires, in-flight
  checks are cancelled and new ones fail open without a request.

### Removed

- `cas_full_url` and CAS `export.csv` downloads: CAS discontinued the export
  endpoint, which now returns HTTP 404. Old configurations using this key
  receive the existing unknown-key warning.

## [0.19.1] - 2026-10-05

### Fixed

- Manual overrides keep the decision claim until the replacement card is
  registered, preventing old buttons from undoing or training during the update.
- Cards whose registration fails are deleted, along with their new evidence
  copies, so retries do not leave duplicates. If card deletion fails, the bot
  attempts to remove its buttons instead.
- Old cards now answer "устарело, см. новую карточку" and lose their buttons even
  when the incident already has a decision. While an enforcement or override is
  in progress, presses answer "already decided: enforced" and keep the buttons,
  so a replacement card that is not registered yet keeps working. "Delete
  evidence" on a non-current card answers "устарело" without touching its buttons.

## [0.19.0] - 2026-10-05

### Changed

- Fake-admin matches against only an admin's display name now send a review-only
  card without sanctions; stronger detectors and the optional LLM still run.
  Username, custom title and suspicious sender-tag matches remain sanctionable.
  `detection.fake_admin_name_match` defaults to `review`; `sanction` restores the
  previous behavior. Outcome logs include `fake_admin_match=` and evidence cards
  include `match:` with the matched fields, admin ID and exact/fuzzy indicator,
  without the names or sender-tag text.
- A later spam edit can promote an unreviewed review-only incident to enforcement.
  The bot copies the edited evidence and sends its new verdict before acting;
  repeated reviews and already enforced incidents remain deduplicated.
- Promoting a review invalidates its old card buttons. Evidence deletion keeps
  track of new copies added while the Telegram delete request is in flight.

## [0.18.0] - 2026-09-26

### Added

- Optional button captcha (`captcha`, default off) when a person joins.
  The bot mutes them until they press the button or the timeout passes,
  then kicks or leaves the mute (`on_fail`). Deadlines live in SQLite and
  survive a restart; the button deadline starts when the prompt is sent.
  An ephemeral button falls back to a normal chat message. Dry-run chats
  are skipped. The bot never lifts a mute that moderation applied
  (`delete_mute`, `mute`, `ban`) after the challenge started, and an
  admin's own change to the member cancels the challenge. Outcomes are
  counted in `tg_antispam_captcha_total{result}`.

- Optional join-request captcha (`captcha.mode: join_request`) for chats
  that admit people by request. The bot listens for `chat_join_request`,
  sends the button to the applicant in private, and approves the request
  on a press. `on_fail: kick` declines the request; `keep_muted` leaves it
  for the admins. A challenge whose button was never stored is left for
  the admins too. The bot needs `can_invite_users`. An ordinary join in
  that chat does not start the button captcha.

- Optional ephemeral welcome (`welcome`, default off) when a person joins.
  Plain text, global or per chat. Shown only to that person; delivery is
  not guaranteed. Dry-run does not apply (it is a notice, not a sanction).
  One greeting per person, plus a per-chat cap on join bursts.

### Changed

- A welcome is sent outside the per-chat sequencer job. The job only
  decides and reserves a rate-limit slot; a slow greeting no longer
  stands in front of moderation for that chat.
- `github.com/go-telegram/bot` v1.27.0 (Bot API 10.3). Ephemeral sends use
  `ephemeral_message_parameters` instead of the removed `receiver_user_id`.
- `chat_join_request` is added to the long-polling `allowed_updates`.

### Security

- An ephemeral send Telegram publishes to the chat (a `message_id` and no
  `ephemeral_message_id`) is deleted at once and returned as an error, so
  a private reply or a welcome cannot stay visible to everyone.

## [0.17.1] - 2026-09-18

### Fixed

- A moderator's `/spam` or `/ban` now acts on a message the detector had
  already recorded but never sanctioned. Previously the command hit the
  duplicate guard and answered "already handled" while nothing had been done —
  in the most common manual case (an automatic verdict whose evidence copy
  failed, e.g. a quiz poll) and for dry-run and review-only incidents alike.
  The existing incident is now claimed atomically, its stored action, reason
  and signals are replaced by the moderator's verdict, the sanction is applied
  to every recorded part of the message, and a new card in the admin chat says
  so. An incident that did sanction, or one another moderator is deciding right
  now, is still refused with "already handled", so no second sanction follows.
- Admin-chat buttons re-read the incident after claiming their decision, so a
  press whose row was loaded before a concurrent `/spam` override (or another
  enforce) finished no longer acts on the stale copy — no second sanction, and
  no undo skipped for a sanction that had just become live.

## [0.17.0] - 2026-09-11

### Added

- Optional `detection.rules.allow_google_maps_links` (default false). When
  enabled, recognized Google Maps URLs alone no longer trigger
  `link_from_untrusted`. Other detectors still see the original links and can
  still sanction the message. Backslash path tricks, empty/non-numeric ports
  and a `..` path segment are not recognized as Maps. Trailing punctuation is
  stripped only from regex-discovered URLs in the message text, not from
  `text_link` / `url` entity bytes, so `https://google.com/maps.` stays
  outside the exception.

## [0.16.0] - 2026-08-30

### Fixed

- A moderator's `/spam` or `/ban` is no longer discarded when the evidence copy
  into the admin chat fails. Enforcement without evidence was limited to
  externally verifiable verdicts, which was right for the detector and wrong
  for a human: the copy exists so that a person can check a machine verdict,
  and there is nothing to check when the person IS the verdict — they typed the
  command as a reply, looking at the message. The failure was total and had no
  way out: a quiz poll is not copyable (Telegram skips it and reports success),
  so `/spam` on one produced no ban, no delete and no complaint, a repeated
  `/spam` was rejected as already handled, and the evidence-failure card
  carries no enforce button by design. Automatic verdicts still fail closed,
  and the card still names an action only when one actually follows.
- Attachment type rules — the `.apk` block among them — no longer depend on how
  the sender chose to upload the file. Extensions and MIME types were read only
  from Telegram's `document`, but the Bot API puts `file_name` and `mime_type`
  on `video`, `animation` and `audio` as well, and `mime_type` on `voice`, so
  the same `list.apk` sent as a video reached no rule at all while
  `MediaKinds` had been listing those very types all along. All five fields are
  now read, symmetrically for a message and for an `external_reply` parent.
- The filename is now really discarded, not merely relabelled. `path.Ext`
  returns everything after the last dot, so a file called
  `отчёт.2 подробности в личку` yielded that whole sentence as its
  "extension" — persisted in the audit row and, with the LLM stage enabled,
  sent to the provider inside `[метаданные сообщения: ...]`, where
  sender-controlled text reads as an authoritative fact about the message. An
  extension is now kept only when it looks like one, and a MIME type only when
  it parses as `type/subtype` after its parameters are cut. Both checks live in
  the adapter, so the guarantee covers stored data and the LLM payload alike,
  and the parameter-stripping no longer exists only inside the rule that
  compares values.
- A validated shape was still not a type, and the sender picks the shape.
  Digits are legal in an extension, so `report.66812345678` passed validation
  and emitted a PHONE NUMBER as the file's "extension" — into the audit row and
  the LLM metadata line, which is the exact leak discarding the filename was
  meant to prevent. An extension now has to contain at least one ASCII letter,
  which every real one does (`.apk`, `.mp4`, `.7z`) and no version, date or
  contact number can. The MIME token alphabet is equally permissive: two words
  joined by a slash satisfy it, so `t.me/joinchat` passed as a "MIME type". The
  top-level half is now matched against IANA's closed registry of ten
  top-level types. The subtype cannot be checked this way — that registry is
  open — so the boundary guarantees a value shaped like a media type, not a
  true one.
- Two more attachment fields are now read for file types: `live_photo` (a MIME
  type, no file name, like `voice`) and the videos nested inside `paid_media`,
  which is a LIST whose video items carry `file_name` and `mime_type` one level
  down — a nil check on the field saw the attachment and read nothing out of
  it. `MediaKinds` had been listing both all along, so this was the same
  "the sender chooses which field the file arrives in" bypass as the video one.
  Both are read symmetrically for a message and for an `external_reply` parent.

### Changed

- The optional LLM stage now also sees the attachment types of the message a
  reply points at. A spammer split the payload from the pitch: the `.apk` went
  out alone, and a separate one-line reply ("Обновили наконец !") sold it. That
  reply carried no attachment, no link and no known words, so it reached the
  model as three innocuous words with nothing to point at and came back HAM.
  The judged message's own metadata line is unchanged; a second line
  (`[сообщение, на которое отвечают: ...]`) is added only when the parent
  actually carries an attachment. The parent's TEXT is never sent — it belongs
  to another person, and what makes the comment spam is the kind of file above
  it, not the words in it.
- That covers BOTH shapes of reply, which matters because the case that got
  through was the second one: the `.apk` had been posted in a private channel,
  and a reply across chats arrives with `reply_to_message` EMPTY, the parent
  described in `external_reply` instead. Reading only `reply_to_message` would
  have fixed a case that was never the problem. The external parent's
  attachment types are carried on their own `domain.Message` fields
  (`ExternalReplyMediaKinds`, `ExternalReplyDocumentExtensions`,
  `ExternalReplyDocumentMIMETypes`) and rendered by the same function as the
  in-chat one, so the two can never describe the same `.apk` differently.
  Exactly one parent line is emitted, whichever way the parent arrived.
- The external parent is deliberately NOT reconstructed into `ReplyTo`, even
  though that would have been the shorter patch. `ReplyTo` is what a
  moderator's `/spam` and `/ham` act on — it names the message to delete and
  the author to ban — and an external reply points at a message id in a chat
  the bot does not moderate. A synthetic parent there would silently re-aim an
  admin command outside the chat.
- Hard rules deliberately still ignore the reply parent, in-chat or external:
  replying to an `.apk` is also what someone warning "не ставьте, это вирус"
  does, so an automatic `delete_mute` on such a reply would be a false ban. The
  reply context reaches only the advisory, fail-open LLM stage.
- Documentation corrected where it contradicted the code. `README.md` no longer
  claims that a failed evidence copy always means "nothing applied";
  `AGENTS.md` and the `admin.Commands` comment no longer promise the same
  fail-closed behaviour for a human and for a detector, which the manual
  exception directly below them already denied; `docs/architecture.md` no
  longer denies that any part of a reply reaches `detect.Normalize` (the
  quote the REPLIER attached does, and always did), and its
  "current implementation boundaries" no longer describe the admin buttons as
  acknowledging without unmuting, unbanning, deleting evidence or training —
  they have done all four for some time. The deliberate narrowness of the
  extension and MIME patterns (ASCII, 12 characters, 64 per MIME component
  against RFC 6838's 127) is now stated where the contract is described, so it
  reads as the privacy trade it is rather than as a bug.

## [0.15.0] - 2026-08-27

### Added

- Hard rules can now block Telegram documents by normalized extension and/or
  MIME type (`detection.rules.banned_document_extensions` and
  `banned_document_mime_types`). This closes the executable-attachment gap
  where an `.apk` looked to every detector like an ordinary `document` with a
  harmless caption. Only the extension and MIME type enter detection, audit
  details, and optional LLM metadata; the user-controlled filename is discarded.

### Changed

- The built-in LLM prompt now explicitly includes unsolicited loan/credit
  offers and vague or euphemistic job/earning offers in its spam definition.

## [0.14.2] - 2026-08-25

### Fixed

- A sanction is no longer applied on evidence that never arrived. Telegram's
  `copyMessages` silently SKIPS messages it cannot copy — a quiz poll is the
  case seen in production, and a poll's option texts are part of what the
  detectors judge — and still reports success, so the call can return a short or empty
  id list with no error. An empty list was read as "evidence copied": the
  incident was marked `evidenced` and the sanction went ahead, leaving the
  admin chat with a verdict card, undo buttons and nothing underneath to
  review them against. It is now treated as the copy having failed and takes
  the existing `evidence_failed` branch — admins are told, and a probabilistic
  verdict (rules, behavior, Bayes, LLM) is not enforced; an externally
  verifiable blocklist hit still is, exactly as when the copy errors out.

### Changed

- A PARTIALLY copied album is still sanctioned — dropping the action would let
  one uncopyable part shield the whole album — but its card now says so:
  `evidence INCOMPLETE: copied N of M messages — the part that triggered the
  verdict may be missing`. An album is judged on the single part carrying its
  text and the copy result is destination ids with no mapping back, so the
  count of missing parts is known and their identity is not. Without the line
  a moderator reviewing a false positive reads the copies as the whole message
  and upholds or overturns the verdict on part of the picture.

## [0.14.1] - 2026-08-25

### Fixed

- The admin-chat verdict card is now sent as a **reply to the copied evidence**
  instead of as an unrelated follow-up message. Incidents from different source
  chats are processed in parallel and an album copies several messages for one
  card, so admin-chat order could legitimately read "evidence A, evidence B,
  card B, card A" — anyone reviewing a false positive by message order would
  then judge one incident's evidence against another's verdict, and unban a
  spammer or refuse to unban a person. The card anchors on the first copied
  message id (`AdminMessage.CopyMessageIDs[0]`), which is enough for an album.

  The card still goes out when the thread cannot be formed, because it is the
  only trace an incident leaves: with no evidence copy at all (the
  `StateEvidenceFailed` branch) it is sent unthreaded as before, it carries
  `allow_sending_without_reply`, and a Telegram refusal that names the reply
  target is retried once without the reply.
