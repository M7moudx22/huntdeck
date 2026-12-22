package notify

import (
	"context"
	"errors"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntmail"
	"github.com/mdpsec/huntdeck/internal/store"
)

// MailSource is the part of the HuntMail client the notifier reads to
// alert about new codes and action links. It is optional: nil keeps mail
// notifications off.
type MailSource interface {
	List(ctx context.Context, f huntmail.Filter) (huntmail.Page, error)
	Get(ctx context.Context, id string) (huntmail.Email, error)
}

// mailNotifySetting marks that the first successful mail listing has been
// recorded, so existing mail on first setup doesn't alert.
const mailNotifySetting = "mail.notify.initialized"

// FromMail builds a notification event for a message that needs the
// user's attention: one with a one-time code or action link, and not a
// newsletter.
func FromMail(e huntmail.Email) (Event, bool) {
	if e.Newsletter || (len(e.Codes) == 0 && e.Action == nil) {
		return Event{}, false
	}
	m := &Mail{ID: e.ID, Subject: e.Subject, Sender: mailSender(e), To: e.To, ReceivedAt: e.ReceivedAt}
	if len(e.Codes) > 0 {
		m.Code = e.Codes[0]
	}
	if e.Action != nil {
		m.ActionKind, m.ActionURL = e.Action.Kind, e.Action.URL
	}
	return Event{Kind: EventMailNew, At: e.ReceivedAt, Platform: "huntmail", Mail: m}, true
}

func mailSender(e huntmail.Email) string {
	if e.HeaderFrom != "" {
		return e.HeaderFrom
	}
	return e.From
}

// queueMailNotifications alerts about new mail with codes or action links.
// The first successful listing only records what's already there; later
// runs insert unseen IDs and notify once each, even across restarts.
func (n *Notifier) queueMailNotifications(ctx context.Context, now time.Time) error {
	if n.Mail == nil {
		return nil
	}
	page, err := n.Mail.List(ctx, huntmail.Filter{Limit: 100, NoText: true})
	if err != nil {
		return nil // HuntMail being down shouldn't break other notifications
	}
	ids := make([]string, 0, len(page.Emails))
	byID := make(map[string]huntmail.Email, len(page.Emails))
	for _, e := range page.Emails {
		ids = append(ids, e.ID)
		byID[e.ID] = e
	}
	set, err := n.Store.Settings(ctx, mailNotifySetting)
	if err != nil {
		return err
	}
	if _, ok := set[mailNotifySetting]; !ok {
		if _, err := n.Store.RecordMailSeen(ctx, ids, now); err != nil {
			return err
		}
		if err := n.Store.MarkMailNotified(ctx, ids, now); err != nil {
			return err
		}
		return n.Store.Write(ctx, func(tx *store.Tx) error {
			return tx.PutSetting(ctx, mailNotifySetting, now.UTC().Format(time.RFC3339))
		})
	}
	if _, err := n.Store.RecordMailSeen(ctx, ids, now); err != nil {
		return err
	}
	pending, err := n.Store.UnnotifiedMailSeen(ctx, 100)
	if err != nil || len(pending) == 0 {
		return err
	}
	var events []Event
	var seen []string
	for _, id := range pending {
		e, ok := byID[id]
		if !ok {
			got, err := n.Mail.Get(ctx, id)
			if errors.Is(err, huntmail.ErrNotFound) {
				seen = append(seen, id)
				continue
			}
			if err != nil {
				continue
			}
			e = got
		}
		seen = append(seen, id)
		if ev, ok := FromMail(e); ok {
			events = append(events, ev)
		}
	}
	if len(events) > 0 {
		chans, err := n.channels(ctx)
		if err != nil {
			return err
		}
		outbox, pendingEvents, err := route(chans, events)
		if err != nil {
			return err
		}
		return n.Store.QueueMailNotifications(ctx, seen, outbox, pendingEvents, now)
	}
	return n.Store.MarkMailNotified(ctx, seen, now)
}
