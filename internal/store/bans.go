package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/bans"
)

// Watched addresses (the TSPU tab): each target's settings, its last verdict
// with every point's state, the verdict changes, and every point's answer
// per run for the history strip.
const bansMigration = `
CREATE TABLE ban_targets (id BIGSERIAL PRIMARY KEY, spec JSONB NOT NULL, created TIMESTAMPTZ NOT NULL);
CREATE TABLE ban_status (
	target_id BIGINT PRIMARY KEY REFERENCES ban_targets (id) ON DELETE CASCADE,
	verdict TEXT NOT NULL, since TIMESTAMPTZ NOT NULL, last_run TIMESTAMPTZ NOT NULL, points JSONB NOT NULL);
CREATE TABLE ban_events (
	id BIGSERIAL PRIMARY KEY, target_id BIGINT NOT NULL REFERENCES ban_targets (id) ON DELETE CASCADE,
	at TIMESTAMPTZ NOT NULL, from_verdict TEXT NOT NULL, to_verdict TEXT NOT NULL, changes JSONB NOT NULL);
CREATE INDEX ban_events_target ON ban_events (target_id, at);
CREATE TABLE ban_results (
	target_id BIGINT NOT NULL REFERENCES ban_targets (id) ON DELETE CASCADE,
	at TIMESTAMPTZ NOT NULL, probe TEXT NOT NULL, state TEXT NOT NULL, stage TEXT NOT NULL DEFAULT '',
	ms REAL NOT NULL DEFAULT 0, bytes BIGINT NOT NULL DEFAULT 0);
CREATE INDEX ban_results_target ON ban_results (target_id, at);
`

// BanStatus is a target's last run.
type BanStatus struct {
	Verdict string       `json:"verdict"`
	Since   time.Time    `json:"since"`
	LastRun time.Time    `json:"last_run"`
	Points  []bans.Point `json:"points"`
}

// BanEvent is one verdict change.
type BanEvent struct {
	TargetID int64         `json:"target_id"`
	At       time.Time     `json:"at"`
	From     string        `json:"from"`
	To       string        `json:"to"`
	Changes  []bans.Change `json:"changes"`
}

// BanResult is one point's answer on one run.
type BanResult struct {
	At    time.Time `json:"at"`
	Probe string    `json:"probe"`
	State string    `json:"state"`
	Stage string    `json:"stage,omitempty"`
	MS    float64   `json:"ms,omitempty"`
	Bytes int64     `json:"bytes,omitempty"`
}

func (s *Store) BanTargets(ctx context.Context) ([]bans.Target, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, spec, created FROM ban_targets ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []bans.Target{}
	for rows.Next() {
		var id int64
		var raw []byte
		var created time.Time
		if err := rows.Scan(&id, &raw, &created); err != nil {
			return nil, err
		}
		var t bans.Target
		if err := json.Unmarshal(raw, &t); err != nil {
			return nil, err
		}
		t.ID, t.CreatedAt = id, created
		out = append(out, t)
	}
	return out, rows.Err()
}

// AddBanTargets stores new targets and returns them with their ids.
func (s *Store) AddBanTargets(ctx context.Context, ts []bans.Target) ([]bans.Target, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	for i := range ts {
		ts[i].ID, ts[i].CreatedAt = 0, now
		b, _ := json.Marshal(ts[i])
		if err := tx.QueryRowContext(ctx, `INSERT INTO ban_targets (spec, created) VALUES ($1, $2) RETURNING id`, b, now).Scan(&ts[i].ID); err != nil {
			return nil, err
		}
	}
	return ts, tx.Commit()
}

func (s *Store) UpdateBanTarget(ctx context.Context, t bans.Target) error {
	id := t.ID
	t.ID, t.CreatedAt = 0, time.Time{}
	b, _ := json.Marshal(t)
	res, err := s.db.ExecContext(ctx, `UPDATE ban_targets SET spec = $2 WHERE id = $1`, id, b)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteBanTargets(ctx context.Context, ids []int64) error {
	for _, id := range ids {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM ban_targets WHERE id = $1`, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) BanStatuses(ctx context.Context) (map[int64]BanStatus, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT target_id, verdict, since, last_run, points FROM ban_status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]BanStatus{}
	for rows.Next() {
		var id int64
		var st BanStatus
		var raw []byte
		if err := rows.Scan(&id, &st.Verdict, &st.Since, &st.LastRun, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &st.Points); err != nil {
			return nil, err
		}
		out[id] = st
	}
	return out, rows.Err()
}

// SaveBanRun stores a run: the new status, every point's answer, and the
// verdict change if there is one (ev nil: none). A target deleted meanwhile
// stores nothing.
func (s *Store) SaveBanRun(ctx context.Context, id int64, st BanStatus, ev *BanEvent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT true FROM ban_targets WHERE id = $1 FOR UPDATE`, id).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	pts, _ := json.Marshal(st.Points)
	if _, err := tx.ExecContext(ctx, `INSERT INTO ban_status (target_id, verdict, since, last_run, points) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (target_id) DO UPDATE SET verdict = $2, since = $3, last_run = $4, points = $5`, id, st.Verdict, st.Since, st.LastRun, pts); err != nil {
		return err
	}
	for _, p := range st.Points {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ban_results (target_id, at, probe, state, stage, ms, bytes) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			id, st.LastRun, p.Probe, p.State, p.Stage, p.MS, p.Bytes); err != nil {
			return err
		}
	}
	if ev != nil {
		ch, _ := json.Marshal(ev.Changes)
		if ev.Changes == nil {
			ch = []byte("[]")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO ban_events (target_id, at, from_verdict, to_verdict, changes) VALUES ($1, $2, $3, $4, $5)`,
			id, ev.At, ev.From, ev.To, ch); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BanHistory is a target's verdict changes and point answers since since,
// newest first, at most limit of each.
func (s *Store) BanHistory(ctx context.Context, id int64, since time.Time, limit int) ([]BanEvent, []BanResult, error) {
	evs := []BanEvent{}
	rows, err := s.db.QueryContext(ctx, `SELECT at, from_verdict, to_verdict, changes FROM ban_events WHERE target_id = $1 AND at >= $2 ORDER BY at DESC LIMIT $3`, id, since, limit)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		e := BanEvent{TargetID: id}
		var raw []byte
		if err := rows.Scan(&e.At, &e.From, &e.To, &raw); err != nil {
			rows.Close()
			return nil, nil, err
		}
		_ = json.Unmarshal(raw, &e.Changes)
		evs = append(evs, e)
	}
	rows.Close()
	res := []BanResult{}
	rows, err = s.db.QueryContext(ctx, `SELECT at, probe, state, stage, ms, bytes FROM ban_results WHERE target_id = $1 AND at >= $2 ORDER BY at DESC LIMIT $3`, id, since, limit)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r BanResult
		if err := rows.Scan(&r.At, &r.Probe, &r.State, &r.Stage, &r.MS, &r.Bytes); err != nil {
			return nil, nil, err
		}
		res = append(res, r)
	}
	return evs, res, rows.Err()
}

// TrimBans drops answers and changes older than before.
func (s *Store) TrimBans(ctx context.Context, before time.Time) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM ban_results WHERE at < $1`, before); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM ban_events WHERE at < $1`, before)
	return err
}
