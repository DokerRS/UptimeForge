package store

import (
	"context"
	"fmt"
	"time"
)

// A trial account that shows up on a device (HWID) another account already
// had is a case, kept once per (trial user, hwid hash). Only the SHA-256 of
// the HWID is stored.
const trialsMigration = `
CREATE TABLE trial_cases (
	id BIGSERIAL PRIMARY KEY, at TIMESTAMPTZ NOT NULL, trial_user BIGINT NOT NULL, hash TEXT NOT NULL,
	previous_user BIGINT NOT NULL DEFAULT 0, others INTEGER NOT NULL DEFAULT 0,
	platform TEXT NOT NULL DEFAULT '', model TEXT NOT NULL DEFAULT '', os TEXT NOT NULL DEFAULT '',
	device_at TIMESTAMPTZ, action TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '',
	trial_name TEXT NOT NULL DEFAULT '', previous_name TEXT NOT NULL DEFAULT '',
	UNIQUE (trial_user, hash));
CREATE INDEX trial_cases_at ON trial_cases (at);
`

// TrialCase is one trial account seen on a device an earlier account used.
type TrialCase struct {
	At           time.Time `json:"at"`
	Trial        int64     `json:"trial"`
	Previous     int64     `json:"previous"`
	Hash         string    `json:"hash"`
	Others       int       `json:"others"`
	Platform     string    `json:"platform,omitempty"`
	Model        string    `json:"model,omitempty"`
	OS           string    `json:"os,omitempty"`
	DeviceAt     time.Time `json:"device_at"`
	Action       string    `json:"action"`
	Error        string    `json:"error,omitempty"`
	TrialName    string    `json:"trial_name,omitempty"`
	PreviousName string    `json:"previous_name,omitempty"`
}

// AddTrialCase stores a case; false when the pair is already there.
func (s *Store) AddTrialCase(ctx context.Context, c TrialCase) (bool, error) {
	var deviceAt any
	if !c.DeviceAt.IsZero() {
		deviceAt = c.DeviceAt
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO trial_cases (at, trial_user, hash, previous_user, others, platform, model, os, device_at, action, error, trial_name, previous_name)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) ON CONFLICT (trial_user, hash) DO NOTHING`,
		c.At, c.Trial, c.Hash, c.Previous, c.Others, c.Platform, c.Model, c.OS, deviceAt, c.Action, c.Error, c.TrialName, c.PreviousName)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// TrialCaseKeys lists every known pair as "<trial>/<hash>".
func (s *Store) TrialCaseKeys(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT trial_user, hash FROM trial_cases`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var u int64
		var h string
		if err := rows.Scan(&u, &h); err != nil {
			return nil, err
		}
		out[fmt.Sprint(u, "/", h)] = true
	}
	return out, rows.Err()
}

// TrialCases lists cases from since on, newest first.
func (s *Store) TrialCases(ctx context.Context, since time.Time, limit int) ([]TrialCase, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT at, trial_user, hash, previous_user, others, platform, model, os, device_at, action, error, trial_name, previous_name
		FROM trial_cases WHERE at >= $1 ORDER BY at DESC, id DESC LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrialCase
	for rows.Next() {
		var c TrialCase
		var dev *time.Time
		if err := rows.Scan(&c.At, &c.Trial, &c.Hash, &c.Previous, &c.Others, &c.Platform, &c.Model, &c.OS, &dev, &c.Action, &c.Error, &c.TrialName, &c.PreviousName); err != nil {
			return nil, err
		}
		c.At = c.At.UTC()
		if dev != nil {
			c.DeviceAt = dev.UTC()
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetTrialAction records what was done about a case; a missing row is fine.
func (s *Store) SetTrialAction(ctx context.Context, trial int64, hash, action, errText string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE trial_cases SET action = $3, error = $4 WHERE trial_user = $1 AND hash = $2`, trial, hash, action, errText)
	return err
}
