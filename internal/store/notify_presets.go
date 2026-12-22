package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// ApplyNotifyPreset changes only rules and timing. Reading compatibility and
// updating within the same transaction avoids overwriting concurrent edits.
func (s *Store) ApplyNotifyPreset(ctx context.Context, presetID, channelID int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		var kind, provider, rules, digest string
		var instant bool
		err := tx.tx.QueryRowContext(ctx, `SELECT kind, provider, rules, instant, digest_at FROM notify_presets WHERE id = ?`, presetID).
			Scan(&kind, &provider, &rules, &instant, &digest)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var channelKind, config string
		err = tx.tx.QueryRowContext(ctx, `SELECT kind, config FROM notify_channels WHERE id = ?`, channelID).Scan(&channelKind, &config)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var cfg struct {
			Provider string `json:"provider"`
		}
		if err := json.Unmarshal([]byte(config), &cfg); err != nil {
			return errors.New("invalid channel configuration")
		}
		normal := func(p string) string {
			if p == "generic" {
				return ""
			}
			return p
		}
		if kind != channelKind || kind == NotifyWebhook && normal(provider) != normal(cfg.Provider) {
			return errors.New("preset and channel must use the same kind and provider")
		}
		_, err = tx.tx.ExecContext(ctx, `UPDATE notify_channels SET rules = ?, instant = ?, digest_at = ?, updated_at = ? WHERE id = ?`,
			rules, b2i(instant), digest, tx.now, channelID)
		return err
	})
}

// NotifyPreset is a reusable set of notification rules and timing (never
// an address or secret), saved from the channel form.
type NotifyPreset struct {
	ID        int64
	Name      string
	Kind      string
	Provider  string
	Rules     string
	Instant   bool
	DigestAt  string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// NotifyPresets returns every saved preset, by name.
func (s *Store) NotifyPresets(ctx context.Context) ([]NotifyPreset, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT id, name, kind, provider, rules, instant, digest_at, created_at, updated_at
		FROM notify_presets ORDER BY lower(name), id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []NotifyPreset
	for rows.Next() {
		var p NotifyPreset
		var instant int
		var created, updated string
		if err := rows.Scan(&p.ID, &p.Name, &p.Kind, &p.Provider, &p.Rules, &instant, &p.DigestAt, &created, &updated); err != nil {
			return nil, err
		}
		p.Instant = instant != 0
		p.CreatedAt, p.UpdatedAt = parseTS(created), parseTS(updated)
		out = append(out, p)
	}
	return out, rows.Err()
}

// NotifyPreset returns one preset, or ErrNotFound.
func (s *Store) NotifyPreset(ctx context.Context, id int64) (*NotifyPreset, error) {
	var p NotifyPreset
	var instant int
	var created, updated string
	err := s.db.R.QueryRowContext(ctx, `SELECT id, name, kind, provider, rules, instant, digest_at, created_at, updated_at
		FROM notify_presets WHERE id = ?`, id).Scan(&p.ID, &p.Name, &p.Kind, &p.Provider, &p.Rules, &instant,
		&p.DigestAt, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.Instant = instant != 0
	p.CreatedAt, p.UpdatedAt = parseTS(created), parseTS(updated)
	return &p, nil
}

// SaveNotifyPreset inserts p (ID 0) or overwrites it by name, returning
// the ID. Names are unique case-insensitively.
func (s *Store) SaveNotifyPreset(ctx context.Context, p NotifyPreset) (int64, error) {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || len(p.Name) > 60 {
		return 0, errors.New("preset name must be 1 to 60 characters")
	}
	if p.Provider == "generic" {
		p.Provider = ""
	}
	var id int64
	err := s.Write(ctx, func(tx *Tx) error {
		if p.ID != 0 {
			res, err := tx.tx.ExecContext(ctx, `UPDATE notify_presets SET name = ?, kind = ?, provider = ?, rules = ?,
				instant = ?, digest_at = ?, updated_at = ? WHERE id = ?`,
				p.Name, p.Kind, p.Provider, p.Rules, b2i(p.Instant), p.DigestAt, tx.now, p.ID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return ErrNotFound
			}
			id = p.ID
			return nil
		}
		if err := tx.tx.QueryRowContext(ctx, `SELECT id FROM notify_presets WHERE lower(name) = lower(?)`, p.Name).Scan(&id); err == nil {
			_, err = tx.tx.ExecContext(ctx, `UPDATE notify_presets SET name = ?, kind = ?, provider = ?, rules = ?,
				instant = ?, digest_at = ?, updated_at = ? WHERE id = ?`,
				p.Name, p.Kind, p.Provider, p.Rules, b2i(p.Instant), p.DigestAt, tx.now, id)
			return err
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		res, err := tx.tx.ExecContext(ctx, `INSERT INTO notify_presets (name, kind, provider, rules, instant, digest_at,
			created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			p.Name, p.Kind, p.Provider, p.Rules, b2i(p.Instant), p.DigestAt, tx.now, tx.now)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	return id, err
}

// DeleteNotifyPreset removes a preset.
func (s *Store) DeleteNotifyPreset(ctx context.Context, id int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		res, err := tx.tx.ExecContext(ctx, `DELETE FROM notify_presets WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}
