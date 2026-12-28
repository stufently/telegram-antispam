package watch

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stufently/telegram-antispam/internal/config"
	"github.com/stufently/telegram-antispam/internal/detect"
	"github.com/stufently/telegram-antispam/internal/store"
	"github.com/stufently/telegram-antispam/internal/telegram"
)

type CaptchaOutcome string

const (
	CaptchaSkip                CaptchaOutcome = "skip"
	CaptchaSkipNotAdmitted     CaptchaOutcome = "skip_not_admitted"
	CaptchaSkipDisabled        CaptchaOutcome = "skip_disabled"
	CaptchaSkipChatDisabled    CaptchaOutcome = "skip_chat_disabled"
	CaptchaSkipDryRun          CaptchaOutcome = "skip_dry_run"
	CaptchaSkipRestricted      CaptchaOutcome = "skip_restricted"
	CaptchaSkipBlocklisted     CaptchaOutcome = "skip_blocklisted"
	CaptchaSkipKnown           CaptchaOutcome = "skip_known"
	CaptchaSkipPending         CaptchaOutcome = "skip_pending"
	CaptchaSkipMode            CaptchaOutcome = "skip_mode"
	CaptchaApprovedKnown       CaptchaOutcome = "approved_known"
	CaptchaPromptFailed        CaptchaOutcome = "prompt_failed"
	CaptchaApproved            CaptchaOutcome = "approved"
	CaptchaFailedDecline       CaptchaOutcome = "failed_decline"
	CaptchaLeftPending         CaptchaOutcome = "left_pending"
	CaptchaChallenged          CaptchaOutcome = "challenged"
	CaptchaPassed              CaptchaOutcome = "passed"
	CaptchaRestrictAfterCancel CaptchaOutcome = "restrict_after_cancel"
	CaptchaReleased            CaptchaOutcome = "released"
	CaptchaFailedKick          CaptchaOutcome = "failed_kick"
	CaptchaFailedMuted         CaptchaOutcome = "failed_muted"
	CaptchaGaveUp              CaptchaOutcome = "gave_up"
	CaptchaCancelledByAdmin    CaptchaOutcome = "cancelled_by_admin"
	CaptchaInvalid             CaptchaOutcome = "invalid"
	CaptchaWrongUser           CaptchaOutcome = "wrong_user"
	CaptchaExpired             CaptchaOutcome = "expired"
	CaptchaCancelledSanction   CaptchaOutcome = "cancelled_sanctioned"
	CaptchaError               CaptchaOutcome = "error"
	captchaGiveUpTries                        = 5
	captchaRetryDelay                         = 60 * time.Second
	captchaRestoreSoon                        = "accepted, access will be restored shortly"
)

type CaptchaStore interface {
	BeginCaptcha(chatID, userID, now, deadline int64, mode string) (store.CaptchaRow, bool, error)
	CaptchaPassed(chatID, userID int64) (bool, error)
	GetCaptcha(chatID, userID int64) (store.CaptchaRow, bool, error)
	TransitionCaptcha(chatID, userID, attempt int64, from []string, to string) (store.CaptchaRow, bool, error)
	MarkCaptchaPassing(chatID, userID, attempt, deadline int64) (store.CaptchaRow, bool, error)
	FailCaptcha(chatID, userID, attempt int64, from []string, action string) (store.CaptchaRow, bool, error)
	RetryCaptcha(chatID, userID, attempt, nextDeadline int64) error
	SetCaptchaPrompt(chatID, userID, attempt, promptChatID int64, ephemeralID, messageID int, deadline int64) (store.CaptchaRow, error)
	DueCaptchas(now int64, limit int) ([]store.CaptchaRow, error)
	SanctionSince(chatID, userID, since int64) (bool, error)
	EnforceRunning(chatID, userID int64) (bool, error)
	TrustCount(chatID, userID int64) (int, error)
	GetChat(chatID int64) (store.ChatRow, bool, error)
}

var _ CaptchaStore = (*store.DB)(nil)

type CaptchaPress struct {
	ID        string
	Data      string
	PresserID int64
}

type captchaPair struct{ chat, user int64 }

type Captcha struct {
	Config    *config.Store
	Store     CaptchaStore
	Port      telegram.Port
	Blocklist detect.BlocklistSource
	SelfID    int64
	Now       func() time.Time
	Count     func(result string)

	mu       sync.Mutex
	inflight map[captchaPair]struct{}
	wg       sync.WaitGroup
}

func (c *Captcha) Go(fn func()) {
	if fn == nil {
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("captcha: panic: %v", rec)
			}
		}()
		fn()
	}()
}

func (c *Captcha) Wait() { c.wg.Wait() }

func IsCaptchaCallback(data string) bool {
	return strings.HasPrefix(data, "cap:")
}

func captchaData(chatID, userID, attempt int64) string {
	return fmt.Sprintf("cap:%d:%d:%d", chatID, userID, attempt)
}

func parseCaptchaData(data string) (chatID, userID, attempt int64, ok bool) {
	rest, found := strings.CutPrefix(data, "cap:")
	if !found {
		return 0, 0, 0, false
	}
	parts := strings.Split(rest, ":")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	var err error
	if chatID, err = strconv.ParseInt(parts[0], 10, 64); err != nil {
		return 0, 0, 0, false
	}
	if userID, err = strconv.ParseInt(parts[1], 10, 64); err != nil {
		return 0, 0, 0, false
	}
	if attempt, err = strconv.ParseInt(parts[2], 10, 64); err != nil || attempt < 1 {
		return 0, 0, 0, false
	}
	return chatID, userID, attempt, true
}

func (c *Captcha) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Captcha) count(out CaptchaOutcome) {
	if c != nil && c.Count != nil && out != "" && out != CaptchaSkip {
		c.Count(string(out))
	}
}

func (c *Captcha) log(err error) {
	log.Printf("captcha: %v", err)
	c.count(CaptchaError)
}

func (c *Captcha) track(chatID, userID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inflight == nil {
		c.inflight = map[captchaPair]struct{}{}
	}
	c.inflight[captchaPair{chatID, userID}] = struct{}{}
}

func (c *Captcha) tracking(chatID, userID int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.inflight[captchaPair{chatID, userID}]
	return ok
}

func (c *Captcha) untrack(chatID, userID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.inflight, captchaPair{chatID, userID})
}

var (
	// errLiftCancelled reports that the row stopped waiting for its lift.
	errLiftCancelled = errors.New("captcha: lift cancelled")
	// errLiftSanctioned reports that the bot sanctioned the member meanwhile.
	errLiftSanctioned = errors.New("captcha: member sanctioned")
	errEnforceRunning = errors.New("captcha: a moderator is sanctioning the member")
)

// liftMute removes the captcha mute. The call may wait long for the queue or a
// 429, so right before every attempt it checks that row is still in the state
// the caller read, neither cancelled by an admin nor settled by another call,
// and that no sanction needs the member muted.
func (c *Captcha) liftMute(ctx context.Context, row store.CaptchaRow, state string) error {
	guard := func() error {
		cur, found, err := c.Store.GetCaptcha(row.ChatID, row.UserID)
		if err != nil {
			return err
		}
		if !found || cur.Attempt != row.Attempt || cur.State != state {
			return errLiftCancelled
		}
		return c.unsanctioned(row)
	}
	if err := guard(); err != nil {
		return err
	}
	return c.Port.UnrestrictMember(telegram.WithGuard(ctx, guard), row.ChatID, row.UserID)
}

// unsanctioned returns an error when the bot restricted the member since the
// captcha began, or may be doing so.
func (c *Captcha) unsanctioned(row store.CaptchaRow) error {
	// Asked first: an Enforce that ends between the two reads has recorded its
	// sanction by then, so the second read sees it.
	running, err := c.Store.EnforceRunning(row.ChatID, row.UserID)
	if err != nil {
		return err
	}
	if running {
		return errEnforceRunning
	}
	sanctioned, err := c.Store.SanctionSince(row.ChatID, row.UserID, row.CreatedAt)
	if err == nil && sanctioned {
		return errLiftSanctioned
	}
	return err
}

// retryLift counts a failed try and schedules another. A row that is settled,
// sanctioned or waiting for an Enforce did not fail: the next sweep reads it
// again, and the wait must not use up the tries.
func (c *Captcha) retryLift(row store.CaptchaRow, err error) {
	if errors.Is(err, errLiftCancelled) || errors.Is(err, errLiftSanctioned) || errors.Is(err, errEnforceRunning) {
		return
	}
	c.retry(row, err)
}

func (c *Captcha) gate(chatID int64) (CaptchaOutcome, config.CaptchaPolicy, error) {
	var pol config.CaptchaPolicy
	if c.Config == nil {
		return CaptchaError, pol, errors.New("captcha: no config")
	}
	cfg := c.Config.Current()
	if cfg == nil {
		return CaptchaError, pol, errors.New("captcha: no config")
	}
	if !telegram.RegisteredChat(cfg, chatID) {
		return CaptchaSkipNotAdmitted, pol, nil
	}
	var on bool
	pol, on = cfg.Captcha.For(chatID)
	if !on {
		return CaptchaSkipDisabled, pol, nil
	}
	row, found, err := c.Store.GetChat(chatID)
	if err != nil {
		return CaptchaError, pol, err
	}
	if found && !row.Enabled {
		return CaptchaSkipChatDisabled, pol, nil
	}
	stored := cfg.Chats.DryRunDefault()
	if found {
		stored = row.DryRun
	}
	if cfg.Chats.DryRunFor(chatID, stored) {
		return CaptchaSkipDryRun, pol, nil
	}
	return "", pol, nil
}

func (c *Captcha) OnJoin(ctx context.Context, ev telegram.JoinEvent, displayName string) (CaptchaOutcome, error) {
	out, pol, err := c.gate(ev.ChatID)
	if out != "" || err != nil {
		return out, err
	}
	if pol.Mode == "join_request" {
		return CaptchaSkipMode, nil
	}
	if ev.Restricted {
		return CaptchaSkipRestricted, nil
	}
	if c.Blocklist != nil && c.Blocklist.Listed(ev.UserID) {
		return CaptchaSkipBlocklisted, nil
	}
	passed, err := c.Store.CaptchaPassed(ev.ChatID, ev.UserID)
	if err != nil {
		return CaptchaError, err
	}
	if passed {
		return CaptchaSkipKnown, nil
	}
	trust, err := c.Store.TrustCount(ev.ChatID, ev.UserID)
	if err != nil {
		return CaptchaError, err
	}
	if trust > 0 {
		return CaptchaSkipKnown, nil
	}
	now := c.now()
	row, started, err := c.Store.BeginCaptcha(ev.ChatID, ev.UserID, now.Unix(), now.Add(pol.Timeout).Unix(), "button")
	if err != nil {
		return CaptchaError, err
	}
	if !started {
		return CaptchaSkipPending, nil
	}
	c.track(ev.ChatID, ev.UserID)
	name := strings.TrimSpace(displayName)
	c.Go(func() { c.challenge(ctx, ev, row.Attempt, pol, name) })
	return CaptchaChallenged, nil
}

func (c *Captcha) challenge(ctx context.Context, ev telegram.JoinEvent, attempt int64, pol config.CaptchaPolicy, displayName string) {
	defer c.untrack(ev.ChatID, ev.UserID)
	if err := c.Port.RestrictMember(ctx, ev.ChatID, ev.UserID, telegram.Perms{CanSend: false}, 0); err != nil {
		if !errors.Is(err, telegram.ErrRefused) {
			// No answer from Telegram: the mute may be in place, and it has no
			// end date. Lift it now, or from the sweep if that fails too.
			c.log(err)
			failed, ok, ferr := c.Store.FailCaptcha(ev.ChatID, ev.UserID, attempt, []string{store.CaptchaNew}, "unrestrict")
			if ferr != nil {
				c.log(ferr)
			} else if ok {
				c.fail(ctx, failed)
			}
			return
		}
		if _, _, terr := c.Store.TransitionCaptcha(ev.ChatID, ev.UserID, attempt, []string{store.CaptchaNew}, store.CaptchaCancelled); terr != nil {
			log.Printf("captcha: %v", terr)
		}
		c.log(err)
		return
	}
	if _, ok, err := c.Store.TransitionCaptcha(ev.ChatID, ev.UserID, attempt, []string{store.CaptchaNew}, store.CaptchaChallenged); err != nil || !ok {
		if err != nil {
			c.log(err)
		}
		c.noteRestrictAfterCancel(ev.ChatID, ev.UserID)
		return
	}
	buttons := [][]telegram.Button{{{Text: pol.ButtonText, Data: captchaData(ev.ChatID, ev.UserID, attempt)}}}
	ephID, err := c.Port.SendCaptchaEphemeral(ctx, ev.ChatID, ev.UserID, pol.Text, buttons)
	var msgID int
	if err != nil {
		text := pol.Text
		if displayName != "" {
			text = displayName + ", " + pol.Text
		}
		msgID, err = c.Port.SendCaptchaMessage(ctx, ev.ChatID, text, buttons)
		ephID = 0
	}
	if err != nil {
		log.Printf("captcha: %v", err)
		failed, ok, ferr := c.Store.FailCaptcha(ev.ChatID, ev.UserID, attempt, []string{store.CaptchaChallenged}, "unrestrict")
		if ferr != nil {
			c.log(ferr)
			return
		}
		if ok {
			c.fail(ctx, failed)
		}
		return
	}
	sentAt := c.now()
	saved, err := c.Store.SetCaptchaPrompt(ev.ChatID, ev.UserID, attempt, 0, ephID, msgID, sentAt.Add(pol.Timeout).Unix())
	if err != nil {
		log.Printf("captcha: %v", err)
		// Record fail-open before dropping the button. If this write also
		// fails, the person can still press; deleting first would leave a
		// mute that the deadline later treats as a failed challenge.
		failed, ok, ferr := c.Store.FailCaptcha(ev.ChatID, ev.UserID, attempt, []string{store.CaptchaChallenged}, "unrestrict")
		if ferr != nil {
			c.log(ferr)
			return
		}
		c.deleteIDs(ctx, store.CaptchaRow{ChatID: ev.ChatID, UserID: ev.UserID, EphemeralID: ephID, MessageID: msgID})
		if ok {
			c.fail(ctx, failed)
		}
		return
	}
	if saved.Attempt != attempt || saved.State != store.CaptchaChallenged {
		c.deleteIDs(ctx, saved)
	}
}

func (c *Captcha) noteRestrictAfterCancel(chatID, userID int64) {
	row, found, err := c.Store.GetCaptcha(chatID, userID)
	if err != nil {
		c.log(err)
		return
	}
	if !found || row.State != store.CaptchaCancelled {
		return
	}
	log.Printf("captcha: restrict after cancel chat=%d user=%d", chatID, userID)
	c.count(CaptchaRestrictAfterCancel)
}

// OnMemberChange cancels a captcha whose member an admin has just changed. The
// sweep may move the row between the read and the write, so a lost write is
// tried again on the new state; a captcha has fewer states than tries.
func (c *Captcha) OnMemberChange(ctx context.Context, ch telegram.MemberChange) (CaptchaOutcome, error) {
	for range 4 {
		out, moved, err := c.cancelByAdmin(ctx, ch)
		if !moved {
			return out, err
		}
	}
	return CaptchaSkip, nil
}

func (c *Captcha) cancelByAdmin(ctx context.Context, ch telegram.MemberChange) (out CaptchaOutcome, moved bool, err error) {
	row, found, err := c.Store.GetCaptcha(ch.ChatID, ch.UserID)
	if err != nil {
		return CaptchaError, false, err
	}
	// A pending release is cancelled too: its retry would undo a restriction the
	// admin has just set by hand.
	releasing := (row.State == store.CaptchaFailing && row.FailAction == "unrestrict") ||
		(row.State == store.CaptchaPassing && row.Mode != "join_request")
	if !found || (row.State != store.CaptchaNew && row.State != store.CaptchaChallenged && !releasing) {
		return CaptchaSkip, false, nil
	}
	if ch.ActorID == c.SelfID || ch.ActorID == ch.UserID {
		return CaptchaSkip, false, nil
	}
	from := []string{store.CaptchaNew, store.CaptchaChallenged}
	if releasing {
		from = []string{row.State}
	}
	updated, ok, err := c.Store.TransitionCaptcha(ch.ChatID, ch.UserID, row.Attempt, from, store.CaptchaCancelled)
	if err != nil {
		return CaptchaError, false, err
	}
	if !ok {
		return CaptchaSkip, true, nil
	}
	c.deleteIDs(ctx, updated)
	return CaptchaCancelledByAdmin, false, nil
}

func (c *Captcha) OnPress(ctx context.Context, p CaptchaPress) (CaptchaOutcome, error) {
	out, answer, err := c.decidePress(ctx, p)
	if answer == "" {
		answer = captchaAnswer(out)
	}
	if aerr := c.Port.AnswerCallback(ctx, p.ID, answer); aerr != nil {
		log.Printf("captcha: answer: %v", aerr)
	}
	c.count(out)
	return out, err
}

func captchaAnswer(out CaptchaOutcome) string {
	switch out {
	case CaptchaWrongUser:
		return "not for you"
	case CaptchaCancelledSanction:
		return "moderators will review"
	case CaptchaError:
		return "try again"
	case CaptchaInvalid:
		return "invalid"
	case CaptchaExpired:
		return "expired"
	case CaptchaPassed, CaptchaApproved:
		return "confirmed"
	default:
		return ""
	}
}

func (c *Captcha) decidePress(ctx context.Context, p CaptchaPress) (CaptchaOutcome, string, error) {
	chatID, userID, attempt, ok := parseCaptchaData(p.Data)
	if !ok {
		return CaptchaInvalid, "", nil
	}
	if p.PresserID != userID {
		return CaptchaWrongUser, "", nil
	}
	row, found, err := c.Store.GetCaptcha(chatID, userID)
	if err != nil {
		return CaptchaError, "", err
	}
	if !found || row.Attempt != attempt || row.State != store.CaptchaChallenged || row.Deadline <= c.now().Unix() {
		return CaptchaExpired, "", nil
	}
	// A join-request applicant is not in the chat yet, so a sanction
	// recorded against the user id cannot be the mute this press would lift.
	join := row.Mode == "join_request"
	if !join {
		sanctioned, serr := c.Store.SanctionSince(chatID, userID, row.CreatedAt)
		if serr != nil {
			return CaptchaError, "", serr
		}
		if sanctioned {
			updated, moved, terr := c.Store.TransitionCaptcha(chatID, userID, attempt, []string{store.CaptchaChallenged}, store.CaptchaCancelled)
			if terr != nil {
				return CaptchaError, "", terr
			}
			if !moved {
				return CaptchaExpired, "", nil
			}
			c.deleteIDs(ctx, updated)
			return CaptchaCancelledSanction, "", nil
		}
	}
	var moved bool
	_, moved, err = c.Store.MarkCaptchaPassing(chatID, userID, attempt, c.now().Unix())
	if err != nil {
		return CaptchaError, "", err
	}
	if !moved {
		return CaptchaExpired, "", nil
	}
	if !join {
		sanctioned, serr := c.Store.SanctionSince(chatID, userID, row.CreatedAt)
		if serr != nil {
			return CaptchaError, captchaRestoreSoon, serr
		}
		if sanctioned {
			updated, moved, terr := c.Store.TransitionCaptcha(chatID, userID, attempt, []string{store.CaptchaPassing}, store.CaptchaCancelled)
			if terr != nil {
				return CaptchaError, captchaRestoreSoon, terr
			}
			if !moved {
				return CaptchaExpired, "", nil
			}
			c.deleteIDs(ctx, updated)
			return CaptchaCancelledSanction, "", nil
		}
	}
	var lift error
	if join {
		lift = c.Port.ApproveJoinRequest(ctx, chatID, userID)
	} else {
		lift = c.liftMute(ctx, row, store.CaptchaPassing)
	}
	if errors.Is(lift, errLiftSanctioned) {
		updated, moved, terr := c.Store.TransitionCaptcha(chatID, userID, attempt, []string{store.CaptchaPassing}, store.CaptchaCancelled)
		if terr != nil {
			return CaptchaError, captchaRestoreSoon, terr
		}
		if !moved {
			return CaptchaExpired, "", nil
		}
		c.deleteIDs(ctx, updated)
		return CaptchaCancelledSanction, "", nil
	}
	if lift != nil && !errors.Is(lift, errLiftCancelled) {
		return CaptchaError, captchaRestoreSoon, lift
	}
	passed, moved, err := c.Store.TransitionCaptcha(chatID, userID, attempt, []string{store.CaptchaPassing}, store.CaptchaPassed)
	if err != nil {
		return CaptchaError, captchaRestoreSoon, err
	}
	if !moved {
		// The sweep can lift the same row while this call is in flight.
		// The mute is already gone; say so when that lift won.
		again, found, gerr := c.Store.GetCaptcha(chatID, userID)
		if gerr != nil {
			return CaptchaError, captchaRestoreSoon, gerr
		}
		if found && again.State == store.CaptchaPassed {
			if join {
				return CaptchaApproved, "", nil
			}
			return CaptchaPassed, "", nil
		}
		return CaptchaExpired, "", nil
	}
	c.deleteIDs(ctx, passed)
	if join {
		return CaptchaApproved, "", nil
	}
	return CaptchaPassed, "", nil
}

func (c *Captcha) Sweep(ctx context.Context) (int, error) {
	due, err := c.Store.DueCaptchas(c.now().Unix(), 100)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, row := range due {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		switch row.State {
		case store.CaptchaNew:
			if c.tracking(row.ChatID, row.UserID) {
				continue
			}
			n++
			if row.Mode == "join_request" {
				c.cancelJoin(ctx, row, store.CaptchaNew, false)
				continue
			}
			failed, ok, ferr := c.Store.FailCaptcha(row.ChatID, row.UserID, row.Attempt, []string{store.CaptchaNew}, "unrestrict")
			if ferr != nil {
				c.log(ferr)
				continue
			}
			if ok {
				c.fail(ctx, failed)
			}
		case store.CaptchaChallenged:
			// Button challenges enter this state before the prompt is sent.
			// A live send is not a restart orphan, even past its old deadline.
			if row.Mode != "join_request" && c.tracking(row.ChatID, row.UserID) {
				continue
			}
			n++
			if row.Mode == "join_request" {
				c.sweepJoinChallenged(ctx, row)
				continue
			}
			c.sweepChallenged(ctx, row)
		case store.CaptchaFailing:
			n++
			c.fail(ctx, row)
		case store.CaptchaPassing:
			n++
			c.sweepPassing(ctx, row)
		}
	}
	return n, nil
}

func (c *Captcha) sweepChallenged(ctx context.Context, row store.CaptchaRow) {
	out, pol, err := c.gate(row.ChatID)
	if err != nil {
		c.log(err)
		return
	}
	action := pol.OnFail
	// With no persisted prompt, a crash interrupted challenge delivery.
	// Never punish someone who had no button to press; fail() still checks
	// for a real sanction before releasing them, including on retries.
	if out != "" || (row.EphemeralID == 0 && row.MessageID == 0) {
		action = "unrestrict"
	} else {
		sanctioned, serr := c.Store.SanctionSince(row.ChatID, row.UserID, row.CreatedAt)
		if serr != nil {
			c.log(serr)
			return
		}
		if sanctioned {
			updated, ok, terr := c.Store.TransitionCaptcha(row.ChatID, row.UserID, row.Attempt, []string{store.CaptchaChallenged}, store.CaptchaCancelled)
			if terr != nil {
				c.log(terr)
				return
			}
			if ok {
				c.deleteIDs(ctx, updated)
				c.count(CaptchaCancelledSanction)
			}
			return
		}
	}
	failed, ok, ferr := c.Store.FailCaptcha(row.ChatID, row.UserID, row.Attempt, []string{store.CaptchaChallenged}, action)
	if ferr != nil {
		c.log(ferr)
		return
	}
	if !ok {
		return
	}
	c.deleteIDs(ctx, failed)
	c.fail(ctx, failed)
}

func (c *Captcha) sweepPassing(ctx context.Context, row store.CaptchaRow) {
	if row.Mode == "join_request" {
		c.sweepJoinPassing(ctx, row)
		return
	}
	sanctioned, err := c.Store.SanctionSince(row.ChatID, row.UserID, row.CreatedAt)
	if err != nil {
		c.log(err)
		return
	}
	if sanctioned {
		updated, ok, terr := c.Store.TransitionCaptcha(row.ChatID, row.UserID, row.Attempt, []string{store.CaptchaPassing}, store.CaptchaCancelled)
		if terr != nil {
			c.log(terr)
			return
		}
		if ok {
			c.deleteIDs(ctx, updated)
			c.count(CaptchaCancelledSanction)
		}
		return
	}
	if row.Tries >= captchaGiveUpTries {
		log.Printf("captcha: gave up chat=%d user=%d passing", row.ChatID, row.UserID)
		if _, ok, terr := c.Store.TransitionCaptcha(row.ChatID, row.UserID, row.Attempt, []string{store.CaptchaPassing}, store.CaptchaCancelled); terr != nil {
			c.log(terr)
			return
		} else if ok {
			c.deleteIDs(ctx, row)
			c.count(CaptchaGaveUp)
		}
		return
	}
	if err := c.liftMute(ctx, row, store.CaptchaPassing); err != nil {
		c.retryLift(row, err)
		return
	}
	updated, ok, terr := c.Store.TransitionCaptcha(row.ChatID, row.UserID, row.Attempt, []string{store.CaptchaPassing}, store.CaptchaPassed)
	if terr != nil {
		c.log(terr)
		return
	}
	if !ok {
		return
	}
	c.deleteIDs(ctx, updated)
	c.count(CaptchaPassed)
}

func (c *Captcha) fail(ctx context.Context, row store.CaptchaRow) {
	if row.FailAction != "keep_muted" && row.Tries >= captchaGiveUpTries {
		c.giveUp(row)
		return
	}
	// Both end with the member free to write, which a sanction applied since
	// the first try must prevent.
	if row.FailAction == "unrestrict" || row.FailAction == "kick" {
		sanctioned, serr := c.Store.SanctionSince(row.ChatID, row.UserID, row.CreatedAt)
		if serr != nil {
			c.log(serr)
			return
		}
		if sanctioned {
			if _, ok, terr := c.Store.TransitionCaptcha(row.ChatID, row.UserID, row.Attempt, []string{store.CaptchaFailing}, store.CaptchaCancelled); terr != nil {
				c.log(terr)
			} else if ok {
				c.count(CaptchaCancelledSanction)
			}
			return
		}
	}
	switch row.FailAction {
	case "unrestrict":
		if err := c.liftMute(ctx, row, store.CaptchaFailing); err != nil {
			c.retryLift(row, err)
			return
		}
		c.finishFail(row, store.CaptchaCancelled, CaptchaReleased)
	case "kick":
		if err := c.Port.BanMember(ctx, row.ChatID, row.UserID); err != nil {
			c.retry(row, err)
			return
		}
		unban := telegram.WithGuard(ctx, func() error { return c.unsanctioned(row) })
		if err := c.Port.UnbanMember(unban, row.ChatID, row.UserID); err != nil {
			c.retryLift(row, err)
			return
		}
		c.finishFail(row, store.CaptchaFailed, CaptchaFailedKick)
	case "keep_muted":
		c.finishFail(row, store.CaptchaFailed, CaptchaFailedMuted)
	case "decline":
		if err := c.Port.DeclineJoinRequest(ctx, row.ChatID, row.UserID); err != nil {
			c.retry(row, err)
			return
		}
		c.finishFail(row, store.CaptchaFailed, CaptchaFailedDecline)
	default:
		log.Printf("captcha: bad action %s", row.FailAction)
		c.giveUp(row)
	}
}

func (c *Captcha) finishFail(row store.CaptchaRow, to string, out CaptchaOutcome) {
	if _, ok, err := c.Store.TransitionCaptcha(row.ChatID, row.UserID, row.Attempt, []string{store.CaptchaFailing}, to); err != nil || !ok {
		log.Printf("captcha: %v", err)
	}
	c.count(out)
}

func (c *Captcha) giveUp(row store.CaptchaRow) {
	to := store.CaptchaFailed
	if row.FailAction == "unrestrict" {
		to = store.CaptchaCancelled
	}
	log.Printf("captcha: gave up chat=%d user=%d %s", row.ChatID, row.UserID, row.FailAction)
	c.finishFail(row, to, CaptchaGaveUp)
}

func (c *Captcha) retry(row store.CaptchaRow, cause error) {
	next := c.now().Add(captchaRetryDelay).Unix()
	if err := c.Store.RetryCaptcha(row.ChatID, row.UserID, row.Attempt, next); err != nil {
		log.Printf("captcha: %v", err)
	}
	log.Printf("captcha: %v", cause)
	c.count(CaptchaError)
}

// deleteIDs removes the prompt. A non-zero PromptChatID is the private chat
// the button was sent to; zero means the group, which is where a button
// captcha posts its fallback message.
func (c *Captcha) deleteIDs(ctx context.Context, row store.CaptchaRow) {
	if row.EphemeralID != 0 {
		if err := c.Port.DeleteEphemeral(ctx, row.ChatID, row.UserID, row.EphemeralID); err != nil {
			log.Printf("captcha: %v", err)
		}
	}
	dest := row.ChatID
	if row.PromptChatID != 0 {
		dest = row.PromptChatID
	}
	if row.MessageID != 0 {
		if err := c.Port.DeleteMessages(ctx, dest, []int{row.MessageID}); err != nil {
			log.Printf("captcha: %v", err)
		}
	}
}
