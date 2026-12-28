# Repository guide

This file applies to the whole repository. It is a compact guide for coding
agents and contributors; user-facing setup remains in `README.md` and
`config.example.yaml`. Each rule below is short. The full wording and the
reasons are in [`docs/invariants.md`](docs/invariants.md), and the operational
details are in [`OPERATIONS.md`](OPERATIONS.md). Read the matching entry there
before changing the code a rule covers.

## Sources of truth

- Running code and its tests define current behavior.
- `config.example.yaml` documents the supported operator configuration and
  defaults. Keep it synchronized with `internal/config`.
- `docs/architecture.md` describes the current runtime wiring, the package map
  and the deliberate implementation boundaries. Read it before changing the
  message path, concurrency, moderation ordering, config reload, or shutdown.
- `CHANGELOG.md` records behavior changes an operator would notice. Add an
  entry under **Unreleased** in the same commit as such a change.
- `docs/superpowers/specs` and `docs/superpowers/plans` are design and delivery
  history. All M1-M7 checklists are complete, but their intermediate-state
  prose can be stale; do not use it over current code and tests.

`tg-antispam` is one Go process using long polling and embedded SQLite; wiring
lives in `cmd/tg-antispam`, business packages under `internal`.

## Development commands

The supported path runs Go in Docker with caches in the repository:

```bash
make test        # make vet / make build / make tidy
./scripts/dev.sh test ./internal/detect -run TestName
./scripts/dev.sh test -race ./...
```

Host-toolchain fallback: see `OPERATIONS.md`. Before handing off a Go change,
run targeted tests while iterating, then at least `make test` and `make vet`.
Format changed Go files with `gofmt`. CI also runs `go test -race ./...` and
golangci-lint; dependency changes require `go.mod` and `go.sum` to stay tidy.

## Non-negotiable invariants

Moderation and evidence:

- Message identity is `(chat_id, message_id)`, never a text hash. Incident
  dedup uses the first message ID (a later album part maps to the album's
  incident via `message_ids`); sort media-group IDs before `copyMessages`.
- Incident row and audit verdict are inserted atomically; the audit row is a
  verdict, not an outcome (join `dry_run` and `state`). Evidence is copied
  before a destructive action, originals are deleted last; dry-run copies but
  never sanctions or deletes. Preserve this order in `internal/incident`.
- The verdict card is a REPLY to `AdminMessage.CopyMessageIDs[0]`, but it is
  always sent: unthreaded without evidence, `allow_sending_without_reply` set,
  one retry without the reply target. Never make delivery conditional on it.
- Admin buttons are real moderation (unban/unmute, delete copies, train Bayes).
  No undo for dry-run or never-`StateActed` incidents. Never imply deleted
  messages are recoverable. Unmute only via `UnrestrictMember`, never
  `RestrictMember` with permissive `Perms`.
- `/spam` and `/ham` dispatch BEFORE `ImmuneSender` in `Handler.onUpdate`,
  never on edits. `/spam` builds a `domain.Incident` and goes through
  `incident.Machine` (exception `actsWithoutEvidence` lives there too), never
  its own delete/mute. Authorization is `admin.Handler.Authorized` (operators
  + LIVE admin list), not `AdminCache`; an unresolvable list denies.
- A moderator correction RELABELS (`store.RelabelSample`), never adds the
  opposite label. Counts floor at zero.
- Admin-card callbacks resolve the source chat off the polling goroutine and
  join its sequencer behind initial enforcement AND command training. Drain
  the callback routing queue before closing the source queues.
- `evidence_failed` and `not_acted` are terminal no-sanction outcomes.
  `not_acted` only on `telegram.ErrRefused`; a timeout/cancel is
  `sanction_unknown` (captcha-protected, retryable, never downgraded, undo
  treats it as sanctioned). Never infer sanction success from the audit alone.
- One decision per incident (`store.RecordDecision`, conditional UPDATE).
  "Delete evidence" is housekeeping and stays available. Undo never lifts a
  later sanction (`store.LaterSanction`).
- A decision claimed before a Telegram call is RELEASED on failure
  (`store.ReleaseDecision`); the audit sample is written only after success.
- Every sanction has a matching undo on the admin buttons; channel senders
  (`banChatSenderChat`) are undone via the persisted `sender_chat_id`.
- Enforcement without evidence only for verdicts not resting on our judgement:
  CAS/LOLS hits and `manual_spam` / `manual_ban`. Everything probabilistic
  fails closed when the evidence copy fails; the admin chat is always told and
  the card names an action only when one follows. The axis is who decided,
  never how sure: list a signal here only if no detector can emit it.
- `/spam` or `/ban` takes over an existing incident only if it never sanctioned
  (`store.ClaimManualOverride`, one conditional UPDATE); otherwise "already
  handled" — never sanctioned twice.
- No `copyMessages` error is NOT evidence present: compare `len(result)` with
  `len(ids)`. Empty takes the no-evidence branch; short is sanctioned and
  flagged "evidence INCOMPLETE: copied N of M". A silently empty copy never
  reaches `StateEvidenced`.
- `delete_mute` also deletes the sender's messages from the last
  `delete_mute_history_window`, only while UNTRUSTED (unreadable trust deletes
  nothing). Not copied as evidence; the card states the count. IDs live only
  in memory (`internal/recent`); cleanup failures never fail the incident.
  The admin Enforce button uses `EnforceWithoutHistory`.

Detection and trust:

- Current chat admins are immune before every detector. On lookup failure,
  honour a match on a stale list but never read absence as proof; defer
  everyone else without trust, still recording behavioral windows. Admin-roster
  events invalidate the TTL cache and beat in-flight fetches. Do not move a
  detector ahead of either immunity gate.
- Trust does not bypass the global blocklist or hard rules; it only skips
  newcomer-oriented stages (fake-admin, Bayes). Edits never bump trust.
- Short-message flood: untrusted only, never captionless media; duplicate flood
  ungated by trust; windows still recorded for trusted users.
- Detectors consume the central normalized representation; add new Telegram
  text surfaces in the adapter/normalizer, not inside detectors.
- Operator patterns (stopwords, banned domains, ...) go through `Deobfuscate`
  before matching; lowercasing is not equivalent.
- An album is judged on the part carrying its text, never `parts[0]`; exactly
  one part is judged.
- Empty Bayes corpus: untrusted text messages report `bayes_borderline` so the
  opt-in LLM runs; no text, no call. A Bayes read ERROR skips the stage — it is
  not an empty corpus.
- Per-chat Bayes is ADDITIVE on top of "global"; feedback trains the scope the
  message was scored against.
- Keep detection deterministic and explainable: stable signal names, and
  cascade-order tests when adding or moving a stage.

Privacy and persisted data:

- Do not store raw message text unless the privacy design is intentionally
  changed and documented. The one exception: incidents persist normalized
  TOKENS (`store.SaveIncidentTokens`), deleted on review and pruned, and an
  Enforce press snapshots the tokens it trained (`store.SaveEnforcedTokens`),
  not pruned, deleted by the final decision; never widen to raw text, links,
  or media ids.
- Attachments retain only a VALIDATED extension (ASCII, at least one letter,
  max 12 chars) and MIME type (top-level type in the IANA registry, components
  max 64 chars); never the filename. Checks live in the adapter. Widen only
  for a reason better than "the standard allows it"; the metadata stays
  sender-reported, so never treat it as trusted.
- Read that metadata from EVERY attachment field (document, video, animation,
  audio, voice, live_photo, paid_media videos) and from `external_reply`.
- Signal Detail carries the least identifying form (a link's host only).
  Anything link-derived and persisted goes through `extractHost`.

Runtime, concurrency, storage, config:

- `internal/telegram` alone depends on the Telegram library; others use
  `telegram.Port`. Extend live and fake implementations together.
- Every outbound `Port` call goes through `queue.Dispatcher`: destructive calls
  high priority, 429 becomes `queue.RetryAfter`, caller cancellation reaches
  in-flight requests.
- One inline polling worker; slow work goes to `Sequencer` (FIFO per chat,
  `Submit` drops on full queue). Do not raise the worker count or bypass the
  sequencer without a replacement ordering design. Jobs run under `recover`.
- SQLite writes via `DB.Write` (single writer), reads via `DB.Read`.
  Migrations are idempotent for fresh and older databases.
- Stored `chats` row = where a chat STARTED; `chats.enforce` /
  `chats.force_dry_run` decide NOW (`ChatsPolicy.DryRunFor`), `force_dry_run`
  wins. Never write a config override back into the row.
- Preserve unset-versus-explicit-zero config semantics (pointers); defaults,
  validation, YAML example and config tests change together.
- New chats default to dry-run. External failures never manufacture spam (LLM
  errors are not-spam; blocklists keep last-good data); an unreadable admin or
  chat lifecycle gate stops moderation.
- Fail-open stages report FAILURE separately (`llm.Outcome.Failed`).
- `tg_antispam_llm_checks_total` counts adjudications, one per message;
  per-provider failures have their own counter.
- Group Privacy is checked at startup and published as
  `tg_antispam_group_privacy_enabled`; anything that can silently empty the
  input stream belongs in the startup report.
- Shutdown: separate signal and work contexts; stop producers (10s), flush
  albums, drain the sequencer (own 30s bound) with the dispatcher live, then
  cancel the dispatcher and close SQLite.
- `/healthz` (process) backs readiness, `/livez` (Telegram) backs liveness;
  never move readiness onto `/livez`. Details: `OPERATIONS.md`.
- The runtime image is distroless: in-pod operator tools must be bot
  subcommands streaming to stdout (`backup -`).

## Change patterns

- Bulk sample import (chart init containers, `import`) must document corpus
  balance where an operator will read it: Bayes includes class priors.
- The LLM system prompt is a per-CALL argument (`Provider.Classify`), never
  provider state; `llm.prompt_overrides` replaces, not extends.
- Unknown config keys are WARNED (`config.UnknownKeys`), never fatal.
- Every exported metric name starts with `tg_antispam_`.
- Put focused tests beside the changed package; use `telegram/fake` and
  `httptest`. Unit tests must not need Telegram, CAS, LOLS, OpenAI,
  Anthropic, or JEV credentials.
- A new config key: struct field, defaulting, validation, explicit-value
  tests, `config.example.yaml`, startup wiring.
- A new Telegram operation: `Port` method, `LivePort`, fake implementation and
  logging, compile-time interface checks, tests, an intentional queue priority.
- A schema change: idempotent migration, tests for a fresh DB and a
  representative pre-change schema.
- Never commit `config.yaml`, `.env`, database files, bot tokens, or LLM API
  keys. Secrets come from env: `BOT_TOKEN`, `OPENAI_API_KEY`,
  `ANTHROPIC_API_KEY`, `JEV_TOKEN` (they override YAML).
- Release: bump `Chart.appVersion` + `version` in `deploy/helm`, then push a
  `v*` tag (CI publishes that exact semver). Never remove the pod template's
  `checksum/config` annotation. Details: `OPERATIONS.md`.
