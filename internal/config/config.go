// Package config loads and validates the YAML config that is the bot's single
// source of truth (spec §10).
package config

import (
	"fmt"
	"math"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/stufently/telegram-antispam/internal/domain"
	"gopkg.in/yaml.v3"
)

// Operators are Telegram user ids allowed to press the admin-chat buttons in
// ANY chat. Without them the only people who can act are administrators of the
// source chat itself, which is wrong for a shared admin chat: a moderator who
// watches the evidence feed but is not an admin of that particular group gets
// "not authorized" and the incident sits unreviewed.
type ChatsPolicy struct {
	Mode          string  `yaml:"mode"`
	StartInDryRun *bool   `yaml:"start_in_dry_run"`
	Allowlist     []int64 `yaml:"allowlist"`
	// Operators may act on incidents from any chat (see the type doc).
	Operators []int64 `yaml:"operators"`
	// Enforce lists chats that moderate for real, overriding whatever
	// dry-run value was stored when the chat first registered. It exists
	// because start_in_dry_run only ever seeds a NEW chat row (see
	// store.RegisterChat): without a config-side override the only way to
	// take an observed chat live would be an UPDATE against the SQLite file,
	// which a GitOps deploy cannot express and a distroless image cannot run.
	Enforce []int64 `yaml:"enforce"`
	// ForceDryRun lists chats pinned to dry-run no matter what is stored or
	// listed in Enforce. It is the brake: one line takes a misbehaving chat
	// out of enforcement without touching the database, and it deliberately
	// wins every conflict.
	ForceDryRun []int64 `yaml:"force_dry_run"`
}

// DryRunFor resolves the effective dry-run flag for chatID, given the value
// stored for that chat (or the policy default when the chat has no row yet).
//
// Config is evaluated last and therefore wins over the stored row: the
// database records where a chat STARTED, the config says where the operator
// wants it NOW. ForceDryRun beats Enforce so that the safe direction always
// has the final word, and a chat named in neither list keeps its stored
// value — listing every chat is not required to keep existing behavior.
func (p ChatsPolicy) DryRunFor(chatID int64, stored bool) bool {
	if containsChat(p.ForceDryRun, chatID) {
		return true
	}
	if containsChat(p.Enforce, chatID) {
		return false
	}
	return stored
}

func containsChat(ids []int64, chatID int64) bool {
	for _, id := range ids {
		if id == chatID {
			return true
		}
	}
	return false
}

// DryRunDefault reports whether new chats start in dry-run. It is a *bool so an
// explicit start_in_dry_run: false is never re-promoted to the default; nil
// (key absent) means the safe default TRUE — a fresh deploy observes and logs
// verdicts without acting until the operator opts into enforcement.
func (p ChatsPolicy) DryRunDefault() bool {
	if p.StartInDryRun == nil {
		return true
	}
	return *p.StartInDryRun
}

// Duration wraps time.Duration so it can be parsed from YAML as a Go
// duration string (e.g. "60s", "5m") via time.ParseDuration, rather than
// requiring a raw integer of nanoseconds. Use Duration() to get the
// underlying time.Duration.
type Duration time.Duration

// DefaultDeleteMuteHistoryWindow is delete_mute_history_window when unset.
const DefaultDeleteMuteHistoryWindow = time.Hour

// HistoryWindow is the effective delete_mute_history_window; 0 means off.
func (c *Config) HistoryWindow() time.Duration {
	if c == nil || c.DeleteMuteHistoryWindow == nil {
		return DefaultDeleteMuteHistoryWindow
	}
	return c.DeleteMuteHistoryWindow.Duration()
}

// Duration returns the underlying time.Duration value.
func (d Duration) Duration() time.Duration { return time.Duration(d) }

// UnmarshalYAML parses a YAML string scalar (e.g. "60s") into a Duration.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// MarshalYAML renders the Duration back as a Go duration string.
func (d Duration) MarshalYAML() (interface{}, error) {
	return time.Duration(d).String(), nil
}

// DetectionRules configures the pure hard-rule detector (detect.Rules).
//
// BlockLinksForUntrusted is a *bool (rather than bool) so that Defaults can
// tell "unset in YAML" (nil, gets the default of true) apart from an
// explicit "false" in the config file — a plain bool can't distinguish
// those two cases since both leave the field at its zero value.
type DetectionRules struct {
	DenyStopwords  []string `yaml:"deny_stopwords"`
	AllowStopwords []string `yaml:"allow_stopwords"`
	// DenyExact matches only when the whole message equals the entry — for
	// words too ordinary to ban as substrings (see detect.Rules.DenyExact).
	DenyExact              []string `yaml:"deny_exact"`
	BlockLinksForUntrusted *bool    `yaml:"block_links_for_untrusted"`
	// AllowGoogleMapsLinks is a *bool so Defaults can tell "unset" (nil,
	// default false) from an explicit true. When true, recognized Google
	// Maps URLs alone do not trigger link_from_untrusted; other detectors
	// still see the original links. Default: false.
	AllowGoogleMapsLinks *bool    `yaml:"allow_google_maps_links"`
	BannedDomains        []string `yaml:"banned_domains"`
	// BannedDocumentExtensions and BannedDocumentMIMETypes reject file
	// attachment types regardless of trust. Empty lists (the defaults) keep
	// the feature disabled; administrators remain immune in the cascade.
	//
	// The keys say "document" for compatibility, but the adapter feeds them
	// the types of video, animation, audio, voice and live-photo attachments
	// too, and of the videos nested inside a paid-media block: which field a
	// file arrives in is the sender's choice, so matching only `document`
	// would make the block optional.
	BannedDocumentExtensions []string `yaml:"banned_document_extensions"`
	BannedDocumentMIMETypes  []string `yaml:"banned_document_mime_types"`
	// MaxLinks, MaxMentions and MaxEmoji cap occurrences in one message from
	// an untrusted sender. 0 (the default) disables each: they are signals,
	// not proof, and the right number is chat-specific.
	MaxLinks    int `yaml:"max_links"`
	MaxMentions int `yaml:"max_mentions"`
	MaxEmoji    int `yaml:"max_emoji"`
}

// DetectionBehavior configures the pure behavioral detector (detect.BehaviorCfg).
//
// DupThreshold, ShortLen, and ShortFloodThreshold are *int (rather than
// int) so that Defaults can tell "unset in YAML" (nil, gets the default)
// apart from an explicit "0" in the config file. This matters because 0 is
// a documented, meaningful value here: detect.CheckBehavior treats
// DupThreshold/ShortFloodThreshold <= 0 as "check disabled" — a plain int
// can't distinguish "user asked to disable this check" from "user didn't
// set this field" since both leave the field at its zero value.
type DetectionBehavior struct {
	DupThreshold        *int     `yaml:"dup_threshold"`
	DupWindow           Duration `yaml:"dup_window"`
	ShortLen            *int     `yaml:"short_len"`
	ShortFloodThreshold *int     `yaml:"short_flood_threshold"`
	ShortWindow         Duration `yaml:"short_window"`
	FlagEdits           bool     `yaml:"flag_edits"`
}

// Detection configures the M3/M4 detection cascade (internal/detect): the
// trust gate threshold, the hard-rule and behavioral detector configs, and
// the M4 naive-Bayes borderline stage (internal/detect.BayesIsSpam).
//
// TrustThreshold is a *int for the same reason as DupThreshold etc: 0 is a
// meaningful explicit value (everyone is immediately trusted) and must not
// be silently promoted to the default.
//
// Values for Detection.BayesScope.
const (
	BayesScopeGlobal  = "global"
	BayesScopePerChat = "per_chat"
)

// Values for Detection.FakeAdminNameMatch.
const (
	FakeAdminNameMatchReview   = "review"
	FakeAdminNameMatchSanction = "sanction"
)

// BayesThreshold is a *float64 for the same nil-vs-zero reason: 0.0 is
// this field's own documented default (a non-negative log-ratio is
// spam-leaning, so threshold 0.0 flags any message the scorer favors
// spam for at all), and a plain float64 can't tell "user explicitly
// wrote 0.0" apart from "user didn't set this field" since both leave
// the field at its zero value.
//
// BayesVocabGuess is a plain int (not a pointer): unlike the threshold,
// 0 is not a meaningful configuration for a vocabulary-size guess (it
// would make every Laplace-smoothed likelihood denominator degenerate),
// so the zero value doubles as "unset" and gets the default.
type Detection struct {
	TrustThreshold *int              `yaml:"trust_threshold"`
	Rules          DetectionRules    `yaml:"rules"`
	Behavior       DetectionBehavior `yaml:"behavior"`

	// BayesEnabled turns the M4 naive-Bayes borderline stage on or off.
	// *bool for the usual nil-vs-false reason: an explicit "false" must
	// not be re-promoted to the default "true". Default: true.
	BayesEnabled *bool `yaml:"bayes_enabled"`
	// BayesThreshold is the minimum log-ratio (see detect.BayesLogRatio)
	// at or above which a message is flagged spam-leaning. Default: 0.0.
	BayesThreshold *float64 `yaml:"bayes_threshold"`
	// BayesVocabGuess is the estimated vocabulary size used for Laplace
	// smoothing (see detect.BayesLogRatio's vocabGuess param). Default: 5000.
	BayesVocabGuess int `yaml:"bayes_vocab_guess"`
	// BayesScope selects whose corpus a message is scored against:
	// "global" (default) — one shared corpus for every chat, or "per_chat"
	// — the shared corpus PLUS what moderators trained in that chat.
	//
	// per_chat exists because the chats disagree about what spam is: buying
	// USDT is the topic of one and the spam being filtered in the others.
	// It is additive, never exclusive — a chat with no training of its own
	// scores exactly as it does under "global", so turning it on cannot
	// silently disarm detection in a quiet chat.
	BayesScope string `yaml:"bayes_scope"`

	// FakeAdminEnabled turns the M5 fake-admin detector on or off. *bool
	// for the usual nil-vs-false reason: an explicit "false" must not be
	// re-promoted to the default "true". Default: true.
	FakeAdminEnabled *bool `yaml:"fake_admin_enabled"`
	// FakeAdminNameMatch chooses review (default) or sanction when only an
	// admin's display name matches. Username, custom title and tag matches
	// remain sanctionable in either mode.
	FakeAdminNameMatch string `yaml:"fake_admin_name_match"`
	// FakeAdminMaxDistance is the maximum edit distance between a
	// display name and a trusted admin name for the fake-admin detector
	// to flag it as an impersonation attempt. A plain int (not a
	// pointer): 0 is not a meaningful configuration (it would only match
	// identical strings, which isn't a useful "unset vs disabled"
	// distinction here), so the zero value doubles as "unset" and gets
	// the default. Default: 1.
	FakeAdminMaxDistance int `yaml:"fake_admin_max_distance"`
	// FakeAdminMinFuzzyLen is the minimum rune length (of the shorter of the
	// two compared names) before fuzzy edit-distance matching is allowed;
	// below it, only an exact match flags. Prevents distance-1 false
	// positives on short names (e.g. "CEO" vs "CFO"). Plain int: 0 doubles as
	// "unset" and gets the default. Default: 5.
	FakeAdminMinFuzzyLen int `yaml:"fake_admin_min_fuzzy_len"`
	// FakeAdminSuspiciousTags is the list of sender tags (a message's
	// sender_tag / author signature) that the fake-admin detector flags,
	// matched by EXACT case-insensitive equality against the sender_tag —
	// not a substring scan of the display name. nil (key absent from YAML)
	// means "unset" and gets the default list; an explicit empty list in
	// YAML ([]) means "disable the suspicious-tag check" and is preserved as
	// empty, not re-defaulted — a YAML [] unmarshals to a non-nil empty
	// slice, so applyDetectionDefaults can tell the two apart with a nil
	// check. Default: ["admin", "support", "verified", "moderator", "админ",
	// "саппорт", "поддержка", "модератор", "модер", "верифицирован"].
	FakeAdminSuspiciousTags []string `yaml:"fake_admin_suspicious_tags"`
	// AdminCacheTTLSeconds is how long the fake-admin detector caches the
	// chat's real admin list before refreshing it, in seconds. A plain
	// int (not a pointer): 0 is not a meaningful TTL (it would disable
	// caching in a way nobody would configure on purpose), so the zero
	// value doubles as "unset" and gets the default. Default: 300.
	AdminCacheTTLSeconds int `yaml:"admin_cache_ttl_seconds"`

	// MediaCaptionMinLen enables the captionless-media review stage: an
	// untrusted sender's attachment with fewer than this many characters of
	// text is copied to the admin chat for a human to judge, WITHOUT any
	// sanction (see domain.Verdict.ReviewOnly). A plain int: 0 doubles as
	// "unset" and means the stage is off, which is also the default —
	// turning it on adds admin-chat traffic proportional to how often
	// members post pictures, and that rate is chat-specific.
	MediaCaptionMinLen int `yaml:"media_caption_min_len"`

	// MeaningfulMinLen is the minimum message length that counts toward a
	// user's trust score (see detect.IsMeaningful). A plain int: 0 doubles
	// as "unset" and gets the historical default of 3, because 0 would mean
	// "an empty message earns trust".
	//
	// It is the price of warming up an account. At 3, five "привет" graduate
	// a newcomer out of Bayes, the LLM and the fake-admin check. Raising it
	// makes that expensive — and makes genuinely terse members stay checked
	// (and, with block_links_for_untrusted, link-blocked) for longer, so the
	// right value is chat-specific.
	MeaningfulMinLen int `yaml:"meaningful_min_len"`

	// ReviewKeyboard surfaces an untrusted sender's message that carries an
	// inline keyboard for human review (no sanction, like the captionless
	// media stage). Only bots can attach one, so under an ordinary member's
	// name it means the message came through a bot — suggestive, but an
	// inline-bot result (via_bot) is ordinary chat use, and those are
	// excluded. Default: false.
	ReviewKeyboard bool `yaml:"review_keyboard"`

	// MediaShadow labels the review card of a captionless PHOTO (the
	// media_caption_min_len stage: no caption or a shorter one, so that
	// value is the shadow's threshold too) with JEV's reading of the
	// picture. It never changes a verdict; see MediaShadow.
	MediaShadow MediaShadow `yaml:"media_shadow"`

	// DeleteJoinMessages and DeleteLeaveMessages remove Telegram's own
	// "X joined" / "X left" service messages. Pure hygiene, no moderation:
	// in a chat where the bot removes spammers daily, those notices pile up
	// into a wall of noise nobody reads. Default: false, because some chats
	// use joins as a greeting cue. Deleting one needs the same rights the
	// bot already has.
	DeleteJoinMessages  bool `yaml:"delete_join_messages"`
	DeleteLeaveMessages bool `yaml:"delete_leave_messages"`

	// ReactionCleanupEnabled turns the M5 reaction-cleanup feature on or
	// off. *bool for the usual nil-vs-false reason: an explicit "false"
	// must not be re-promoted to the default "true". Default: true.
	ReactionCleanupEnabled *bool `yaml:"reaction_cleanup_enabled"`

	// EphemeralNoticeEnabled turns the M5 ephemeral moderation-notice
	// feature on or off. *bool for the usual nil-vs-false reason, even
	// though the default itself is false here: an explicit "true" must
	// not be left indistinguishable from "unset" (both would otherwise
	// read as the zero value). Default: false — off by default, since
	// delivery to a chat isn't guaranteed and the notice text is
	// chat-specific (see EphemeralNoticeText).
	EphemeralNoticeEnabled *bool `yaml:"ephemeral_notice_enabled"`
	// EphemeralNoticeText is the text of the ephemeral moderation notice
	// posted when EphemeralNoticeEnabled is true. Plain string: there is
	// no meaningful distinction between "unset" and "" here, since an
	// empty notice text is simply "no notice to show". Default: "".
	EphemeralNoticeText string `yaml:"ephemeral_notice_text"`
}

// Blocklist configures LOLS snapshots and cached per-user CAS checks for new
// members/messages (internal/blocklist).
//
// Enabled is a *bool for the usual nil-vs-false reason: an explicit "false"
// must not be re-promoted to the default "true". Default: true.
type Blocklist struct {
	// Enabled turns both LOLS snapshots and CAS checks on or off. Default: true.
	Enabled *bool `yaml:"enabled"`

	// LolsFullURL is the source of the full lols.bot ban list, fetched
	// every FullRefresh interval. Default: "https://lols.bot/spam/banlist.txt".
	LolsFullURL string `yaml:"lols_full_url"`
	// LolsDeltaURL is the source of the incremental (last-hour) lols.bot
	// ban list, fetched every DeltaRefresh interval.
	// Default: "https://lols.bot/spam/banlist-1h.txt".
	LolsDeltaURL string `yaml:"lols_delta_url"`
	// CasCheckEnabled enables per-user CAS checks. Default: true.
	CasCheckEnabled *bool `yaml:"cas_check_enabled"`
	// CasCheckURL is the CAS endpoint. Default: "https://api.cas.chat/check".
	CasCheckURL string `yaml:"cas_check_url"`
	// CasAPIKey is the Combot API key CAS requires on every request (sent as
	// "Authorization: Bearer"). The CAS_API_KEY env var overrides it. Without
	// a key the CAS check is skipped: CAS answers 401 to keyless requests.
	CasAPIKey string `yaml:"cas_api_key"`
	// CasPositiveTTL caches listed users. Default: 24h.
	CasPositiveTTL Duration `yaml:"cas_positive_ttl"`
	// CasNegativeTTL caches clean users. Default: 6h.
	CasNegativeTTL Duration `yaml:"cas_negative_ttl"`
	// CasTimeout bounds a whole CAS request. Default: 2s.
	CasTimeout Duration `yaml:"cas_timeout"`
	// CasRatePerSec caps CAS requests without waiting. Default: 10.
	CasRatePerSec float64 `yaml:"cas_rate_per_sec"`
	// CasBurst allows a short burst of CAS requests. Default: 20.
	CasBurst int `yaml:"cas_burst"`

	// FullRefresh is how often the full LOLS list is re-fetched. Default: 6h.
	FullRefresh Duration `yaml:"full_refresh"`
	// DeltaRefresh is how often the incremental ban list (LolsDeltaURL)
	// is re-fetched. Default: 1h.
	DeltaRefresh Duration `yaml:"delta_refresh"`
	// HTTPTimeout is the per-request timeout for LOLS snapshots. Default: 30s.
	HTTPTimeout Duration `yaml:"http_timeout"`
}

// Ops configures the M7 observability surface: the metrics HTTP server and
// the daily digest scheduler.
//
// MetricsEnabled and DigestEnabled are *bool for the usual nil-vs-false
// reason: an explicit "false" in the config file must not be re-promoted to
// the default "true" (see Blocklist.Enabled for the same pattern).
type Ops struct {
	// MetricsEnabled turns the /metrics + /healthz HTTP server on or off.
	// Default: true.
	MetricsEnabled *bool `yaml:"metrics_enabled"`
	// MetricsAddr is the listen address for the metrics HTTP server, e.g.
	// ":9090". Default: ":9090".
	MetricsAddr string `yaml:"metrics_addr"`
	// DigestEnabled turns the daily admin-chat digest scheduler on or off.
	// Default: true.
	DigestEnabled *bool `yaml:"digest_enabled"`
	// DigestInterval is how often the digest is sent. Default: 24h. A
	// non-positive value is clamped to the default (per M6's Blocklist
	// lesson: a non-positive interval would panic time.NewTicker in the
	// scheduler goroutine).
	DigestInterval Duration `yaml:"digest_interval"`
	// IncidentTokenRetention is how long an unreviewed incident's captured
	// tokens are kept for a later admin button to train Bayes on. Reviewed
	// incidents drop their tokens at once; this only bounds the queue nobody
	// acted on. Read at startup; the prune runs at startup and then daily, so
	// a row can outlive it by up to a day. Default: 2160h (90 days). A non-positive
	// value falls back to the default rather than disabling the prune, which
	// would keep message-derived content forever.
	IncidentTokenRetention Duration `yaml:"incident_token_retention"`
}

// DefaultIncidentTokenRetention is the ops.incident_token_retention default.
const DefaultIncidentTokenRetention = 90 * 24 * time.Hour

// DefaultMediaShadowCaptionMinLen is detection.media_caption_min_len when
// media_shadow is enabled and the threshold is left unset (0): photos with
// no caption or one shorter than 20 characters are raised and labelled.
const DefaultMediaShadowCaptionMinLen = 20

// MediaShadow configures the image shadow of the captionless-media stage:
// the photo is downloaded, sent to TypeSafe's JEV with image questions
// (advertising? contact or QR?) and the probabilities are written on the
// admin card and into the audit row. Label only: the verdict stays review
// only, and any failure leaves the card as it would have been.
//
// Disabled by default because it sends members' pictures to an external
// service. Enabled is a plain bool: false is both the default and the only
// value an omitted key may mean.
type MediaShadow struct {
	Enabled bool `yaml:"enabled"`
	// APIKey is the JEV key; env JEV_TOKEN overrides it, as for the JEV
	// provider. No key means the shadow is not wired (logged at startup).
	APIKey string `yaml:"api_key"`
	// Model defaults to jev-latest; APIBase to the official endpoint.
	Model   string `yaml:"model"`
	APIBase string `yaml:"api_base"`
	// Timeout bounds one observation (download, resize, API call). It runs
	// on the chat's queue before the card is sent, so it is also the most a
	// card can be delayed. Default 8s; must be between 0 and 30s.
	Timeout Duration `yaml:"timeout"`
}

// LLMProvider is one configured LLM backend for the borderline stage (§5.4).
// Kind selects the API ("openai", "anthropic" or "jev"); APIKey and Model are the
// credentials and model name for that API.
type LLMProvider struct {
	// Shadow observes messages without contributing to the moderation verdict.
	Shadow bool `yaml:"shadow"`
	// Provider prompts replace shared prompts; chat exceptions must be covered.
	Prompt          string           `yaml:"prompt"`
	PromptOverrides map[int64]string `yaml:"prompt_overrides"`
	Kind            string           `yaml:"kind"`
	APIKey          string           `yaml:"api_key"`
	Model           string           `yaml:"model"`
	// APIBase overrides the provider's endpoint. Empty means the official
	// one. It exists so a deployment can point the same provider at a
	// compatible gateway (a proxy, a self-hosted or third-party
	// OpenAI-compatible server) without a code change; the client code
	// already supported it and only the config did not expose it.
	APIBase string `yaml:"api_base"`
	// Threshold and MaxSymbols apply only to JEV. Pointers distinguish omitted
	// defaults (0.30 and 6000) from explicitly invalid zero values.
	Threshold  *float64 `yaml:"threshold"`
	MaxSymbols *int     `yaml:"max_symbols"`
	// CriteriaSpam and CriteriaHam apply only to JEV: they become the typed
	// question's criteria (what counts as spam / as legitimate), while the
	// selected prompt stays the question itself. Both or neither; omitted
	// keeps the legacy criteria that defer to the prompt. CriteriaOverrides
	// replaces the pair per chat and, with criteria set, must cover every chat
	// that has a prompt override — a chat whose norms differ needs both.
	CriteriaSpam      string                `yaml:"criteria_spam"`
	CriteriaHam       string                `yaml:"criteria_ham"`
	CriteriaOverrides map[int64]JEVCriteria `yaml:"criteria_overrides"`
	// GibberishShadowThreshold, JEV only and only on a VOTING provider, adds
	// a second question to the same call: is the message random keyboard
	// mashing (umputun/tg-spam #468). It is a SHADOW: the answer is a label
	// on the card and a signal in the audit, never a vote; the threshold only
	// says which side of it the label reports. Unset means the question is
	// not asked; when set it must be in (0, 1] (upstream measured 0.50).
	GibberishShadowThreshold *float64 `yaml:"gibberish_shadow_threshold"`
}

// JEVCriteria is one chat's replacement for criteria_spam/criteria_ham.
type JEVCriteria struct {
	Spam string `yaml:"spam"`
	Ham  string `yaml:"ham"`
}

// PromptFor returns the system prompt to use for chatID: its override when one
// is configured, otherwise the shared prompt (empty means the built-in one).
func (l LLM) PromptFor(chatID int64) string {
	if p, ok := l.PromptOverrides[chatID]; ok && strings.TrimSpace(p) != "" {
		return p
	}
	return l.Prompt
}

// ProviderPromptFor selects the first non-blank provider chat override,
// provider prompt, or shared chat/global prompt. Blank means built-in defaults.
func (l LLM) ProviderPromptFor(i int, chatID int64) string {
	p := l.Providers[i]
	for _, prompt := range []string{p.PromptOverrides[chatID], p.Prompt, l.PromptFor(chatID)} {
		if strings.TrimSpace(prompt) != "" {
			return prompt
		}
	}
	return ""
}

// LLM configures the optional, opt-in borderline LLM adjudication stage
// (spec §5.4). It runs configured external classification APIs over a message whose
// Bayes score sits within BorderlineBand of the threshold and combines their
// verdicts under Policy. It is disabled by default because it sends message
// text to an external service (spec §9 privacy rules).
//
// Enabled is a *bool so an explicit "false" is never re-promoted; unlike the
// Blocklist/Ops blocks its default is FALSE (privacy: external calls are
// opt-in).
type LLM struct {
	// Enabled turns the borderline LLM stage on. Default: false.
	Enabled *bool `yaml:"enabled"`
	// Policy combines votes. "any" flags any successful spam vote. "all"
	// requires unanimous spam. "consensus" also requires unanimity to act
	// and sends other outcomes with a spam vote to review. Default: "any".
	Policy string `yaml:"policy"`
	// BorderlineBand is the width below BayesThreshold within which a message
	// is sent to the LLM. Must be > 0 for the stage to ever run. Default: 0.5.
	// Ignored when AlwaysForUntrusted is true.
	BorderlineBand float64 `yaml:"borderline_band"`
	// AlwaysForUntrusted sends every scoreable message from an untrusted
	// sender to the LLM instead of only the ones near the threshold.
	//
	// Turn it on when the Bayes corpus is too small for the band to mean
	// anything: with a few hundred documents, ordinary job-offer spam scores
	// far BELOW the threshold, so a band-gated stage never sees it and the
	// bot passes it silently (observed 2026-08-22, before this flag existed).
	// Cost stays bounded by the trust gate — only a newcomer's first
	// TrustThreshold messages can reach the paid stage. Default: false.
	AlwaysForUntrusted bool `yaml:"always_for_untrusted"`
	// HTTPTimeout bounds each provider call. Default: 10s.
	HTTPTimeout Duration `yaml:"http_timeout"`
	// Providers lists the classification backends. An empty list disables the
	// stage regardless of Enabled.
	Providers []LLMProvider `yaml:"providers"`
	// PromptOverrides replaces Prompt for specific chats, keyed by chat id.
	//
	// It exists because one prompt cannot serve chats with opposite norms:
	// in a trading chat "buying USDT" is the topic, while in the others it is
	// the exact spam being filtered. An override REPLACES the whole prompt
	// (it does not extend it), so it must restate every category it still
	// wants — the same trap as any "custom prompt" setting: edit the shared
	// list and the overrides silently keep the old one.
	PromptOverrides map[int64]string `yaml:"prompt_overrides"`
	// Prompt overrides the built-in classifier system prompt. The built-in
	// one is English and generic; a chat with its own norms (a marketplace
	// where "selling my used X" is legitimate, a crypto chat where coin
	// names are not automatically spam) needs its own wording, and hardcoding
	// one prompt makes those chats unservable. Empty ⇒ built-in prompt.
	Prompt string `yaml:"prompt"`
	// Temperature is sent to the provider only when set. It is a *float64
	// because "unset" and "0" must differ: reasoning models REJECT an
	// explicit temperature, so sending 0 by default would break them, while
	// 0 is exactly what a classic completion model wants.
	Temperature *float64 `yaml:"temperature"`
	// MaxTokens caps the reply length. Unset (or 0) means "do not send a
	// cap" for providers that allow omitting it. A tiny cap is actively
	// harmful with reasoning models, which spend the budget thinking and
	// then return an empty answer — which the stage reads as "not spam".
	MaxTokens int `yaml:"max_tokens"`
	// ReasoningEffort is sent to OpenAI providers as reasoning_effort
	// (umputun/tg-spam #467). Unset ⇒ "medium" for reasoning models
	// (o1/o3/o4, gpt-5, gpt-6; not their -chat/search variants) when
	// temperature is unset, and no key otherwise: models without reasoning
	// support (gpt-4o-mini) reject it. "none" always omits the
	// key; "low" / "medium" / "high" go out verbatim; "off" sends the API's
	// "none", which disables thinking on models that accept it. Other
	// providers ignore it.
	ReasoningEffort string `yaml:"reasoning_effort"`
}

// reasoningEfforts are the accepted llm.reasoning_effort values.
var reasoningEfforts = map[string]bool{"": true, "none": true, "off": true, "low": true, "medium": true, "high": true}

// Welcome is the optional ephemeral greeting for a person who joins.
// Off unless enabled with non-empty text. Delivery is not guaranteed and
// dry-run does not apply: this is a notice, not a sanction. Enabled and
// MaxPerMinute are pointers so explicit false and 0 are kept (defaults:
// false and 20).
type Welcome struct {
	Enabled      *bool                 `yaml:"enabled"`
	Text         string                `yaml:"text"`
	MaxPerMinute *int                  `yaml:"max_per_minute"`
	Chats        map[int64]WelcomeChat `yaml:"chats"`
}

// WelcomeChat overrides Welcome for one chat. A nil Enabled means "inherit
// the global switch"; a non-empty Text replaces the global text.
type WelcomeChat struct {
	Enabled *bool  `yaml:"enabled"`
	Text    string `yaml:"text"`
}

// telegramMessageRunes is the Bot API message length limit, counted in
// Unicode code points rather than bytes.
const telegramMessageRunes = 4096

// For resolves the greeting for chatID. A chat entry whose Enabled is
// non-nil decides whether that chat is on; otherwise the global switch does.
// Text is the chat entry's text when it is non-empty after trimming,
// otherwise the global text. ok is true only when the chat is on and the
// resolved text is non-empty.
func (w Welcome) For(chatID int64) (text string, ok bool) {
	enabled := w.Enabled != nil && *w.Enabled
	text = strings.TrimSpace(w.Text)
	if chat, found := w.Chats[chatID]; found {
		if chat.Enabled != nil {
			enabled = *chat.Enabled
		}
		if trimmed := strings.TrimSpace(chat.Text); trimmed != "" {
			text = trimmed
		}
	}
	if !enabled || text == "" {
		return text, false
	}
	return text, true
}

// Captcha is the global button-captcha block. Timeout, Text and ButtonText
// are pointers so an explicit 0s or empty string is still there for Validate
// to reject. Nil means the key was omitted and takes the default. A chat
// entry keeps the zero value as "inherit".
type Captcha struct {
	Enabled    *bool                 `yaml:"enabled"`
	Mode       string                `yaml:"mode"`
	Timeout    *Duration             `yaml:"timeout"`
	OnFail     string                `yaml:"on_fail"`
	Text       *string               `yaml:"text"`
	ButtonText *string               `yaml:"button_text"`
	Chats      map[int64]CaptchaChat `yaml:"chats"`
}

type CaptchaChat struct {
	Enabled    *bool    `yaml:"enabled"`
	Mode       string   `yaml:"mode"`
	Timeout    Duration `yaml:"timeout"`
	OnFail     string   `yaml:"on_fail"`
	Text       string   `yaml:"text"`
	ButtonText string   `yaml:"button_text"`
}

type CaptchaPolicy struct {
	Mode       string
	Timeout    time.Duration
	OnFail     string
	Text       string
	ButtonText string
}

const (
	defaultCaptchaText   = "Press the button below to confirm you are not a bot, otherwise you will be removed from the chat."
	defaultCaptchaButton = "I am not a bot"
	captchaTimeoutMin    = 30 * time.Second
	captchaTimeoutMax    = time.Hour
	captchaButtonRunes   = 64
)

func (c Captcha) For(chatID int64) (CaptchaPolicy, bool) {
	en := c.Enabled != nil && *c.Enabled
	p := CaptchaPolicy{
		Mode:       c.Mode,
		Timeout:    captchaDuration(c.Timeout, 2*time.Minute),
		OnFail:     c.OnFail,
		Text:       captchaString(c.Text, defaultCaptchaText),
		ButtonText: captchaString(c.ButtonText, defaultCaptchaButton),
	}
	if ch, ok := c.Chats[chatID]; ok {
		if ch.Enabled != nil {
			en = *ch.Enabled
		}
		if ch.Mode != "" {
			p.Mode = ch.Mode
		}
		if ch.Timeout != 0 {
			p.Timeout = time.Duration(ch.Timeout)
		}
		if ch.OnFail != "" {
			p.OnFail = ch.OnFail
		}
		if ch.Text != "" {
			p.Text = strings.TrimSpace(ch.Text)
		}
		if ch.ButtonText != "" {
			p.ButtonText = strings.TrimSpace(ch.ButtonText)
		}
	}
	return p, en
}

func captchaDuration(d *Duration, fallback time.Duration) time.Duration {
	if d == nil {
		return fallback
	}
	return time.Duration(*d)
}

func captchaString(s *string, fallback string) string {
	if s == nil {
		return fallback
	}
	return strings.TrimSpace(*s)
}

type Config struct {
	BotToken    string        `yaml:"bot_token"`
	AdminChatID int64         `yaml:"admin_chat_id"`
	Action      domain.Action `yaml:"action"`
	// DeleteMuteHistoryWindow: with action delete_mute, an UNTRUSTED
	// sender's other messages in the same chat from this far back are
	// deleted together with the one that triggered the incident. A spammer
	// often posts a first message that passes and is caught only on the
	// second; ban already revokes earlier messages, delete_mute did not.
	// Pointer so an explicit "0s" (disabled) is not re-promoted to the
	// default. Default: 1h. Negative is rejected.
	DeleteMuteHistoryWindow *Duration   `yaml:"delete_mute_history_window"`
	Chats                   ChatsPolicy `yaml:"chats"`
	Detection               Detection   `yaml:"detection"`
	Blocklist               Blocklist   `yaml:"blocklist"`
	Ops                     Ops         `yaml:"ops"`
	LLM                     LLM         `yaml:"llm"`
	Welcome                 Welcome     `yaml:"welcome"`
	Captcha                 Captcha     `yaml:"captcha"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(b)
}

func Parse(b []byte) (*Config, error) {
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.applyDetectionDefaults()
	if c.DeleteMuteHistoryWindow == nil {
		def := Duration(DefaultDeleteMuteHistoryWindow)
		c.DeleteMuteHistoryWindow = &def
	}
	c.applyBlocklistDefaults()
	c.applyOpsDefaults()
	c.applyLLMDefaults()
	c.applyWelcomeDefaults()
	c.applyCaptchaDefaults()
	// BOT_TOKEN env overrides bot_token from the file, so the token can be
	// supplied by a Kubernetes Secret / Docker secret and kept out of the
	// config file entirely (12-factor). Env wins when both are set.
	if v := os.Getenv("BOT_TOKEN"); v != "" {
		c.BotToken = v
	}
	// Same reasoning for the LLM credentials: a Secret-supplied env var keeps
	// them out of the config file, which in a Kubernetes deploy is a
	// ConfigMap in version control. Env wins when both are set.
	for i := range c.LLM.Providers {
		var envKey string
		switch c.LLM.Providers[i].Kind {
		case "openai":
			envKey = "OPENAI_API_KEY"
		case "anthropic":
			envKey = "ANTHROPIC_API_KEY"
		case "jev":
			envKey = "JEV_TOKEN"
		default:
			continue
		}
		if v := os.Getenv(envKey); v != "" {
			c.LLM.Providers[i].APIKey = v
		}
	}
	if v := os.Getenv("JEV_TOKEN"); v != "" {
		c.Detection.MediaShadow.APIKey = v
	}
	if v := os.Getenv("CAS_API_KEY"); v != "" {
		c.Blocklist.CasAPIKey = v
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// applyDetectionDefaults fills in sane defaults for any Detection field left
// unset in the YAML. Pointer fields (TrustThreshold, DupThreshold,
// ShortLen, ShortFloodThreshold, BlockLinksForUntrusted,
// AllowGoogleMapsLinks, BayesEnabled,
// BayesThreshold, FakeAdminEnabled, ReactionCleanupEnabled,
// EphemeralNoticeEnabled) are treated as unset only when nil, so an
// explicit "0" (or "false"/"true") in the config file is always honored
// rather than clobbered — 0 is a documented, meaningful value for the
// threshold fields (see DetectionBehavior and Detection docs). Duration
// window fields are treated as unset at their zero value, since a 0
// window is not a documented "disable" and isn't a value anyone would
// configure on purpose. BayesVocabGuess, FakeAdminMaxDistance, and
// AdminCacheTTLSeconds are likewise treated as unset at their zero value,
// since 0 is not a meaningful configuration for any of them (see
// Detection doc). FakeAdminSuspiciousTags is treated as unset only when
// nil, so an explicit empty list ([]) is preserved rather than
// re-defaulted (see Detection doc).
func (c *Config) applyDetectionDefaults() {
	// The media shadow labels what the captionless-media stage raises, so
	// the stage's threshold is the shadow's threshold too. Enabling the
	// shadow without setting it turns the stage on at the default instead
	// of leaving a configuration that does nothing.
	if c.Detection.MediaShadow.Enabled && c.Detection.MediaCaptionMinLen == 0 {
		c.Detection.MediaCaptionMinLen = DefaultMediaShadowCaptionMinLen
	}
	if c.Detection.MediaShadow.Model == "" {
		c.Detection.MediaShadow.Model = "jev-latest"
	}
	if c.Detection.MediaShadow.Timeout == 0 {
		c.Detection.MediaShadow.Timeout = Duration(8 * time.Second)
	}
	if c.Detection.TrustThreshold == nil {
		def := 5
		c.Detection.TrustThreshold = &def
	}
	if c.Detection.Rules.BlockLinksForUntrusted == nil {
		def := true
		c.Detection.Rules.BlockLinksForUntrusted = &def
	}
	if c.Detection.Rules.AllowGoogleMapsLinks == nil {
		def := false
		c.Detection.Rules.AllowGoogleMapsLinks = &def
	}
	b := &c.Detection.Behavior
	if b.DupThreshold == nil {
		def := 3
		b.DupThreshold = &def
	}
	if b.DupWindow == 0 {
		b.DupWindow = Duration(60 * time.Second)
	}
	if b.ShortLen == nil {
		def := 10
		b.ShortLen = &def
	}
	if b.ShortFloodThreshold == nil {
		def := 5
		b.ShortFloodThreshold = &def
	}
	if b.ShortWindow == 0 {
		b.ShortWindow = Duration(30 * time.Second)
	}
	// FlagEdits defaults to false, which is already the zero value, so
	// there is nothing to fill in.
	if c.Detection.BayesEnabled == nil {
		def := true
		c.Detection.BayesEnabled = &def
	}
	if c.Detection.BayesThreshold == nil {
		// A conservative positive default: require clearer spam evidence than
		// the neutral 0.0 boundary, reducing false positives on a trained
		// corpus. Operators tune this precisely via detect.Evaluate.
		def := 1.0
		c.Detection.BayesThreshold = &def
	}
	if c.Detection.BayesScope == "" {
		c.Detection.BayesScope = BayesScopeGlobal
	}
	if c.Detection.BayesVocabGuess == 0 {
		c.Detection.BayesVocabGuess = 5000
	}
	if c.Detection.FakeAdminEnabled == nil {
		def := true
		c.Detection.FakeAdminEnabled = &def
	}
	if c.Detection.FakeAdminNameMatch == "" {
		c.Detection.FakeAdminNameMatch = FakeAdminNameMatchReview
	}
	if c.Detection.FakeAdminMaxDistance == 0 {
		c.Detection.FakeAdminMaxDistance = 1
	}
	if c.Detection.FakeAdminMinFuzzyLen == 0 {
		c.Detection.FakeAdminMinFuzzyLen = 5
	}
	if c.Detection.FakeAdminSuspiciousTags == nil {
		c.Detection.FakeAdminSuspiciousTags = []string{"admin", "support", "verified", "moderator", "админ", "саппорт", "поддержка", "модератор", "модер", "верифицирован"}
	}
	if c.Detection.AdminCacheTTLSeconds == 0 {
		c.Detection.AdminCacheTTLSeconds = 300
	}
	if c.Detection.ReactionCleanupEnabled == nil {
		def := true
		c.Detection.ReactionCleanupEnabled = &def
	}
	if c.Detection.EphemeralNoticeEnabled == nil {
		def := false
		c.Detection.EphemeralNoticeEnabled = &def
	}
	// EphemeralNoticeText defaults to "", which is already the zero
	// value, so there is nothing to fill in.
}

// applyBlocklistDefaults fills in sane defaults for any Blocklist field
// left unset in the YAML. Booleans are treated as unset only when nil, so an
// explicit "false" in the config file is always honored rather than
// clobbered (see Blocklist doc). Empty URLs and nonpositive durations/numbers
// use defaults; they are not meaningful configurations for these fields.
func (c *Config) applyBlocklistDefaults() {
	if c.Blocklist.Enabled == nil {
		def := true
		c.Blocklist.Enabled = &def
	}
	if c.Blocklist.LolsFullURL == "" {
		c.Blocklist.LolsFullURL = "https://lols.bot/spam/banlist.txt"
	}
	if c.Blocklist.LolsDeltaURL == "" {
		c.Blocklist.LolsDeltaURL = "https://lols.bot/spam/banlist-1h.txt"
	}
	if c.Blocklist.CasCheckEnabled == nil {
		def := true
		c.Blocklist.CasCheckEnabled = &def
	}
	if c.Blocklist.CasCheckURL == "" {
		c.Blocklist.CasCheckURL = "https://api.cas.chat/check"
	}
	if c.Blocklist.CasPositiveTTL <= 0 {
		c.Blocklist.CasPositiveTTL = Duration(24 * time.Hour)
	}
	if c.Blocklist.CasNegativeTTL <= 0 {
		c.Blocklist.CasNegativeTTL = Duration(6 * time.Hour)
	}
	if c.Blocklist.CasTimeout <= 0 {
		c.Blocklist.CasTimeout = Duration(2 * time.Second)
	}
	if c.Blocklist.CasRatePerSec <= 0 {
		c.Blocklist.CasRatePerSec = 10
	}
	if c.Blocklist.CasBurst <= 0 {
		c.Blocklist.CasBurst = 20
	}
	// Intervals are clamped at <= 0 (not just == 0): a negative full/delta
	// interval would panic time.NewTicker inside the syncer goroutine and
	// crash the process, and a non-positive HTTP timeout would disable the
	// fetch deadline. A non-positive value is treated as unset → default.
	if c.Blocklist.FullRefresh <= 0 {
		c.Blocklist.FullRefresh = Duration(6 * time.Hour)
	}
	if c.Blocklist.DeltaRefresh <= 0 {
		c.Blocklist.DeltaRefresh = Duration(1 * time.Hour)
	}
	if c.Blocklist.HTTPTimeout <= 0 {
		c.Blocklist.HTTPTimeout = Duration(30 * time.Second)
	}
}

// applyOpsDefaults fills in sane defaults for any Ops field left unset in
// the YAML. MetricsEnabled and DigestEnabled are treated as unset only when
// nil, so an explicit "false" in the config file is always honored rather
// than clobbered (see Ops doc). MetricsAddr is treated as unset at its zero
// value, since an empty listen address is not a documented, meaningful
// configuration. DigestInterval is clamped at <= 0 (not just == 0): a
// negative interval would panic time.NewTicker inside the digest scheduler
// goroutine and crash the process (see applyBlocklistDefaults for the same
// M6 lesson).
func (c *Config) applyOpsDefaults() {
	if c.Ops.MetricsEnabled == nil {
		def := true
		c.Ops.MetricsEnabled = &def
	}
	if c.Ops.MetricsAddr == "" {
		c.Ops.MetricsAddr = ":9090"
	}
	if c.Ops.DigestEnabled == nil {
		def := true
		c.Ops.DigestEnabled = &def
	}
	if c.Ops.DigestInterval <= 0 {
		c.Ops.DigestInterval = Duration(24 * time.Hour)
	}
	if c.Ops.IncidentTokenRetention <= 0 {
		c.Ops.IncidentTokenRetention = Duration(DefaultIncidentTokenRetention)
	}
}

// applyWelcomeDefaults fills Welcome fields left unset. Enabled defaults
// to false (a greeting is opt-in) and MaxPerMinute to 20. An explicit
// value, including false and 0, is left alone so Validate can reject 0.
func (c *Config) applyWelcomeDefaults() {
	if c.Welcome.Enabled == nil {
		def := false
		c.Welcome.Enabled = &def
	}
	if c.Welcome.MaxPerMinute == nil {
		def := 20
		c.Welcome.MaxPerMinute = &def
	}
	if c.Welcome.Chats == nil {
		c.Welcome.Chats = map[int64]WelcomeChat{}
	}
}

func (c *Config) applyCaptchaDefaults() {
	if c.Captcha.Enabled == nil {
		def := false
		c.Captcha.Enabled = &def
	}
	if c.Captcha.Mode == "" {
		c.Captcha.Mode = "button"
	}
	if c.Captcha.Timeout == nil {
		d := Duration(2 * time.Minute)
		c.Captcha.Timeout = &d
	}
	if c.Captcha.OnFail == "" {
		c.Captcha.OnFail = "kick"
	}
	if c.Captcha.Text == nil {
		s := defaultCaptchaText
		c.Captcha.Text = &s
	}
	if c.Captcha.ButtonText == nil {
		s := defaultCaptchaButton
		c.Captcha.ButtonText = &s
	}
	if c.Captcha.Chats == nil {
		c.Captcha.Chats = map[int64]CaptchaChat{}
	}
}

// applyLLMDefaults fills LLM fields left unset. Enabled defaults to FALSE
// (external calls are opt-in), so — unlike the other blocks — a nil Enabled
// stays disabled.
func (c *Config) applyLLMDefaults() {
	for i := range c.LLM.Providers {
		p := &c.LLM.Providers[i]
		if p.Kind != "jev" {
			continue
		}
		if p.Model == "" {
			p.Model = "jev-latest"
		}
		if p.Threshold == nil {
			v := 0.30
			p.Threshold = &v
		}
		if p.MaxSymbols == nil {
			v := 6000
			p.MaxSymbols = &v
		}
	}
	if c.LLM.Enabled == nil {
		def := false
		c.LLM.Enabled = &def
	}
	if c.LLM.Policy == "" {
		c.LLM.Policy = "any"
	}
	if c.LLM.BorderlineBand == 0 {
		c.LLM.BorderlineBand = 0.5
	}
	if c.LLM.HTTPTimeout <= 0 {
		c.LLM.HTTPTimeout = Duration(10 * time.Second)
	}
}

func blank(s string) bool { return strings.TrimSpace(s) == "" }

// validateJEVCriteria rejects half-set criteria pairs and prompt-overridden
// chats left on the provider-wide criteria, which would silently apply the
// wrong chat's norms.
func (l LLM) validateJEVCriteria(i int) error {
	p := l.Providers[i]
	if blank(p.CriteriaSpam) != blank(p.CriteriaHam) {
		return fmt.Errorf("llm.providers[%d]: criteria_spam and criteria_ham must be set together", i)
	}
	if blank(p.CriteriaSpam) {
		if len(p.CriteriaOverrides) > 0 {
			return fmt.Errorf("llm.providers[%d].criteria_overrides requires criteria_spam and criteria_ham", i)
		}
		return nil
	}
	for chatID, c := range p.CriteriaOverrides {
		if blank(c.Spam) || blank(c.Ham) {
			return fmt.Errorf("llm.providers[%d].criteria_overrides[%d] needs both spam and ham", i, chatID)
		}
	}
	for _, overrides := range []map[int64]string{p.PromptOverrides, l.PromptOverrides} {
		for chatID := range overrides {
			if _, ok := p.CriteriaOverrides[chatID]; !ok {
				return fmt.Errorf("llm.providers[%d].criteria_overrides must cover chat %d", i, chatID)
			}
		}
	}
	return nil
}

func (c *Config) Validate() error {
	if c.BotToken == "" {
		return fmt.Errorf("bot_token is required")
	}
	if c.AdminChatID == 0 {
		return fmt.Errorf("admin_chat_id is required")
	}
	switch c.Chats.Mode {
	case "auto", "allowlist", "owners_only":
	default:
		return fmt.Errorf("chats.mode must be auto|allowlist|owners_only, got %q", c.Chats.Mode)
	}
	switch c.Detection.BayesScope {
	case "", BayesScopeGlobal, BayesScopePerChat:
	default:
		return fmt.Errorf("detection.bayes_scope must be %s|%s, got %q",
			BayesScopeGlobal, BayesScopePerChat, c.Detection.BayesScope)
	}
	if ms := c.Detection.MediaShadow; ms.Timeout < 0 || ms.Timeout.Duration() > 30*time.Second {
		return fmt.Errorf("detection.media_shadow.timeout must be between 0 and 30s, got %s", ms.Timeout.Duration())
	}
	// The shadow only ever sees what the captionless-media stage raises, so
	// enabling it without that stage is a configuration that does nothing.
	if c.Detection.MediaShadow.Enabled && c.Detection.MediaCaptionMinLen < 0 {
		return fmt.Errorf("detection.media_shadow.enabled requires detection.media_caption_min_len >= 0 (0 = default %d)", DefaultMediaShadowCaptionMinLen)
	}
	switch c.Detection.FakeAdminNameMatch {
	case "", FakeAdminNameMatchReview, FakeAdminNameMatchSanction:
	default:
		return fmt.Errorf("detection.fake_admin_name_match must be %s|%s, got %q",
			FakeAdminNameMatchReview, FakeAdminNameMatchSanction, c.Detection.FakeAdminNameMatch)
	}
	// An enforce entry outside the allowlist can never fire (the allowlist
	// gate drops the update before moderation), so it is an operator typo
	// with a silent, dangerous failure mode: the chat looks configured for
	// enforcement and quietly moderates nothing. Reject it loudly instead.
	if c.Chats.Mode == "allowlist" {
		for _, id := range c.Chats.Enforce {
			if !containsChat(c.Chats.Allowlist, id) {
				return fmt.Errorf("chats.enforce contains %d, which is not in chats.allowlist", id)
			}
		}
	}
	switch c.Action {
	case domain.ActionDeleteMute, domain.ActionMute, domain.ActionBan, domain.ActionDeleteOnly:
	default:
		return fmt.Errorf("action must be delete_mute|mute|ban|delete_only, got %q", c.Action)
	}
	if c.DeleteMuteHistoryWindow != nil && *c.DeleteMuteHistoryWindow < 0 {
		return fmt.Errorf("delete_mute_history_window must not be negative, got %s", c.DeleteMuteHistoryWindow.Duration())
	}
	// Checked even with the stage off: a typo here would otherwise surface
	// only on the day someone enables it, as a 400 on every call that the
	// fail-open stage turns into a silently disabled check.
	if !reasoningEfforts[c.LLM.ReasoningEffort] {
		return fmt.Errorf("llm.reasoning_effort must be low|medium|high|off|none, got %q", c.LLM.ReasoningEffort)
	}
	if c.LLM.Enabled != nil && *c.LLM.Enabled {
		switch c.LLM.Policy {
		case "any", "all", "consensus":
		default:
			return fmt.Errorf("llm.policy must be any|all|consensus, got %q", c.LLM.Policy)
		}
		if len(c.LLM.Providers) == 0 {
			return fmt.Errorf("llm.enabled is true but no llm.providers are configured")
		}
		voting := false
		for i, p := range c.LLM.Providers {
			voting = voting || !p.Shadow
			if strings.TrimSpace(p.Prompt) != "" {
				for chatID := range c.LLM.PromptOverrides {
					if strings.TrimSpace(p.PromptOverrides[chatID]) == "" {
						return fmt.Errorf("llm.providers[%d].prompt_overrides must cover chat %d", i, chatID)
					}
				}
			}
			switch p.Kind {
			case "openai", "anthropic", "jev":
			default:
				return fmt.Errorf("llm.providers[%d].kind must be openai|anthropic|jev, got %q", i, p.Kind)
			}
			if p.Kind == "jev" {
				if p.Threshold == nil || math.IsNaN(*p.Threshold) || math.IsInf(*p.Threshold, 0) || *p.Threshold <= 0 || *p.Threshold > 1 {
					return fmt.Errorf("llm.providers[%d].threshold must be finite and in (0, 1]", i)
				}
				if p.MaxSymbols == nil || *p.MaxSymbols <= 0 {
					return fmt.Errorf("llm.providers[%d].max_symbols must be positive", i)
				}
				if err := c.LLM.validateJEVCriteria(i); err != nil {
					return err
				}
				if g := p.GibberishShadowThreshold; g != nil {
					if math.IsNaN(*g) || math.IsInf(*g, 0) || *g <= 0 || *g > 1 {
						return fmt.Errorf("llm.providers[%d].gibberish_shadow_threshold must be finite and in (0, 1]", i)
					}
					if p.Shadow {
						return fmt.Errorf("llm.providers[%d].gibberish_shadow_threshold requires a voting provider (shadow: false)", i)
					}
				}
			} else if p.GibberishShadowThreshold != nil {
				return fmt.Errorf("llm.providers[%d]: gibberish_shadow_threshold requires kind jev", i)
			} else if p.Threshold != nil || p.MaxSymbols != nil {
				return fmt.Errorf("llm.providers[%d]: threshold and max_symbols require kind jev", i)
			} else if p.CriteriaSpam != "" || p.CriteriaHam != "" || len(p.CriteriaOverrides) > 0 {
				return fmt.Errorf("llm.providers[%d]: criteria_spam, criteria_ham and criteria_overrides require kind jev", i)
			}
			if p.APIKey == "" {
				return fmt.Errorf("llm.providers[%d] (%s) missing api_key", i, p.Kind)
			}
			if p.Model == "" {
				return fmt.Errorf("llm.providers[%d] (%s) missing model", i, p.Kind)
			}
		}
		if !voting {
			return fmt.Errorf("llm requires at least one voting provider")
		}
	}
	if err := c.validateWelcome(); err != nil {
		return err
	}
	if err := c.validateCaptcha(); err != nil {
		return err
	}
	return nil
}

func (c *Config) validateCaptcha() error {
	g := c.Captcha
	text := captchaString(g.Text, "")
	button := captchaString(g.ButtonText, "")
	var timeout Duration
	if g.Timeout != nil {
		timeout = *g.Timeout
	}
	if err := captchaFields("captcha", g.Mode, g.OnFail, text, button, timeout, true, true); err != nil {
		return err
	}
	if c.Chats.Mode == "allowlist" {
		for id := range g.Chats {
			if !containsChat(c.Chats.Allowlist, id) {
				return fmt.Errorf("captcha.chats contains %d, which is not in chats.allowlist", id)
			}
		}
	}
	for id, chat := range g.Chats {
		key := fmt.Sprintf("captcha.chats[%d]", id)
		if err := captchaFields(key, chat.Mode, chat.OnFail, chat.Text, chat.ButtonText, chat.Timeout, false, false); err != nil {
			return err
		}
		if pol, on := g.For(id); on && (pol.Text == "" || pol.ButtonText == "") {
			return fmt.Errorf("%s text or button_text is empty while captcha is enabled", key)
		}
	}
	return nil
}

func captchaFields(key, mode, onFail, text, button string, timeout Duration, timeoutRequired, rejectEmpty bool) error {
	if err := captchaMode(key+".mode", mode); err != nil {
		return err
	}
	if err := captchaOnFail(key+".on_fail", onFail); err != nil {
		return err
	}
	if err := captchaTimeout(key+".timeout", timeout, timeoutRequired); err != nil {
		return err
	}
	if err := captchaText(key+".text", text, rejectEmpty); err != nil {
		return err
	}
	return captchaButton(key+".button_text", button, rejectEmpty)
}

func captchaMode(key, mode string) error {
	switch mode {
	case "", "button", "join_request":
		return nil
	default:
		return fmt.Errorf("%s %q is not supported", key, mode)
	}
}

func captchaOnFail(key, action string) error {
	switch action {
	case "", "kick", "keep_muted":
		return nil
	default:
		return fmt.Errorf("%s must be kick|keep_muted, got %q", key, action)
	}
}

func captchaTimeout(key string, d Duration, required bool) error {
	if d == 0 && !required {
		return nil
	}
	if time.Duration(d) < captchaTimeoutMin || time.Duration(d) > captchaTimeoutMax {
		return fmt.Errorf("%s must be between 30s and 1h, got %s", key, time.Duration(d))
	}
	return nil
}

func captchaText(key, text string, rejectEmpty bool) error {
	if rejectEmpty && strings.TrimSpace(text) == "" {
		return fmt.Errorf("%s is empty", key)
	}
	if n := utf8.RuneCountInString(strings.TrimSpace(text)); n > telegramMessageRunes {
		return fmt.Errorf("%s is %d runes, the Telegram limit is %d", key, n, telegramMessageRunes)
	}
	return nil
}

func captchaButton(key, text string, rejectEmpty bool) error {
	if rejectEmpty && strings.TrimSpace(text) == "" {
		return fmt.Errorf("%s is empty", key)
	}
	if n := utf8.RuneCountInString(strings.TrimSpace(text)); n > captchaButtonRunes {
		return fmt.Errorf("%s is %d runes, the limit is %d", key, n, captchaButtonRunes)
	}
	return nil
}

func (c *Config) validateWelcome() error {
	if c.Welcome.MaxPerMinute != nil && *c.Welcome.MaxPerMinute < 1 {
		return fmt.Errorf("welcome.max_per_minute must be >= 1, got %d", *c.Welcome.MaxPerMinute)
	}
	if n := utf8.RuneCountInString(strings.TrimSpace(c.Welcome.Text)); n > telegramMessageRunes {
		return fmt.Errorf("welcome.text is %d runes, the Telegram limit is %d", n, telegramMessageRunes)
	}
	globalOn := c.Welcome.Enabled != nil && *c.Welcome.Enabled
	if globalOn && strings.TrimSpace(c.Welcome.Text) == "" {
		return fmt.Errorf("welcome.text is empty while welcome.enabled is true")
	}
	if c.Chats.Mode == "allowlist" {
		for id := range c.Welcome.Chats {
			if !containsChat(c.Chats.Allowlist, id) {
				return fmt.Errorf("welcome.chats contains %d, which is not in chats.allowlist", id)
			}
		}
	}
	for id, chat := range c.Welcome.Chats {
		if n := utf8.RuneCountInString(strings.TrimSpace(chat.Text)); n > telegramMessageRunes {
			return fmt.Errorf("welcome.chats[%d].text is %d runes, the Telegram limit is %d", id, n, telegramMessageRunes)
		}
		on := globalOn
		if chat.Enabled != nil {
			on = *chat.Enabled
		}
		if !on {
			continue
		}
		if _, ok := c.Welcome.For(id); !ok {
			return fmt.Errorf("welcome.chats[%d] is enabled but the welcome text is empty", id)
		}
	}
	return nil
}
