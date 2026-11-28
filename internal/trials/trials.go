// Package trials tells a repeat trial from a first one by the device: a
// Remnawave account that looks like the free trial and appears on a device
// (HWID) another account already had.
//
// It is pure logic: the panel is read and the cases stored elsewhere
// (internal/app). The HWID leaves this package only as a SHA-256 hash.
package trials

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"time"

	"github.com/wh3r3ar3you/uptimeforge/internal/checks"
)

const (
	ModeOff     = "off"
	ModeNotify  = "notify"
	ModeDisable = "disable"
)

// Profile is what a trial account looks like in the panel.
type Profile struct {
	Devices   int `yaml:"devices" json:"devices"`
	TrafficGB int `yaml:"traffic_gb" json:"traffic_gb"` // 0: unlimited
	Days      int `yaml:"days" json:"days"`
}

// Rule is the remnawave.trials setting. Zero values take the defaults.
type Rule struct {
	Mode     string    `yaml:"mode" json:"mode,omitempty"` // off, notify (default) or disable
	Profiles []Profile `yaml:"profiles" json:"profiles,omitempty"`
	// Tolerance is how far an account's term may be from the profile's days.
	Tolerance checks.Duration `yaml:"tolerance" json:"tolerance,omitempty"` // default 1d
	// Recent is how long ago the trial's device may have been added to count.
	Recent checks.Duration `yaml:"recent" json:"recent,omitempty"` // default 24h
	// IgnoreOver skips a device held by more than this many accounts (a
	// shared family device or a reseller); 0 never skips.
	IgnoreOver int             `yaml:"ignore_over" json:"ignore_over,omitempty"`
	Interval   checks.Duration `yaml:"interval" json:"interval,omitempty"` // between rounds, default 5m
	// SparePaid keeps a trial from being disabled when another account on the
	// device is active and not a trial (usually the same person's second
	// Telegram or a family member). nil: on.
	SparePaid *bool `yaml:"spare_paid" json:"spare_paid,omitempty"`
}

// Effective is the rule with defaults filled in; r may be nil.
func (r *Rule) Effective() Rule {
	var o Rule
	if r != nil {
		o = *r
		o.Profiles = slices.Clone(r.Profiles)
		if r.SparePaid != nil {
			v := *r.SparePaid
			o.SparePaid = &v
		}
	}
	if o.Mode == "" {
		o.Mode = ModeNotify
	}
	if o.Profiles == nil {
		o.Profiles = []Profile{{Devices: 2, TrafficGB: 30, Days: 7}}
	}
	def := func(d *checks.Duration, v time.Duration) {
		if *d == 0 {
			*d = checks.Duration(v)
		}
	}
	def(&o.Tolerance, 24*time.Hour)
	def(&o.Recent, 24*time.Hour)
	def(&o.Interval, 5*time.Minute)
	return o
}

// Validate checks an effective rule.
func (r Rule) Validate() error {
	if r.Mode != ModeOff && r.Mode != ModeNotify && r.Mode != ModeDisable {
		return errors.New("remnawave.trials.mode must be off, notify or disable")
	}
	if len(r.Profiles) == 0 {
		return errors.New("remnawave.trials.profiles needs at least one profile")
	}
	for i, p := range r.Profiles {
		if p.Devices < 1 || p.Devices > 100 {
			return fmt.Errorf("remnawave.trials.profiles[%d].devices must be between 1 and 100", i)
		}
		if p.TrafficGB < 0 {
			return fmt.Errorf("remnawave.trials.profiles[%d].traffic_gb must not be negative", i)
		}
		if p.Days < 1 || p.Days > 365 {
			return fmt.Errorf("remnawave.trials.profiles[%d].days must be between 1 and 365", i)
		}
	}
	if d := r.Tolerance.D(); d < 0 || d > 3*24*time.Hour {
		return errors.New("remnawave.trials.tolerance must be between 0 and 3d")
	}
	if d := r.Recent.D(); d < time.Hour || d > 14*24*time.Hour {
		return errors.New("remnawave.trials.recent must be between 1h and 14d")
	}
	if r.IgnoreOver != 0 && r.IgnoreOver < 2 {
		return errors.New("remnawave.trials.ignore_over must be 0 or at least 2")
	}
	if d := r.Interval.D(); d < 2*time.Minute || d > time.Hour {
		return errors.New("remnawave.trials.interval must be between 2m and 1h")
	}
	return nil
}

// User is what the panel says about a subscriber.
type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username,omitempty"`
	TelegramID   int64     `json:"telegram_id,omitempty"`
	Status       string    `json:"status,omitempty"`
	Tag          string    `json:"tag,omitempty"`
	DeviceLimit  int       `json:"device_limit"`
	TrafficBytes int64     `json:"traffic_bytes"` // 0: unlimited
	CreatedAt    time.Time `json:"created_at"`
	ExpireAt     time.Time `json:"expire_at"`
}

// Device is one HWID registered under one user.
type Device struct {
	HWID      string    `json:"hwid"`
	UserID    int64     `json:"user_id"`
	Platform  string    `json:"platform,omitempty"`
	OSVersion string    `json:"os_version,omitempty"`
	Model     string    `json:"model,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// IsTrial tells whether the account has the device limit, traffic and term of
// one of the profiles.
func (r Rule) IsTrial(u User) bool {
	term := u.ExpireAt.Sub(u.CreatedAt)
	gbs := int(math.Round(float64(u.TrafficBytes) / (1 << 30)))
	for _, p := range r.Profiles {
		if u.DeviceLimit != p.Devices || gbs != p.TrafficGB {
			continue
		}
		diff := term - time.Duration(p.Days)*24*time.Hour
		if diff < 0 {
			diff = -diff
		}
		if diff <= r.Tolerance.D() {
			return true
		}
	}
	return false
}

// Spares tells a case that is reported but never disabled: spare_paid is on
// and an account on the device, any besides the trial, is active and not a
// trial (Case.PaidOnDevice).
func (r Rule) Spares(c Case) bool {
	if r.SparePaid != nil && !*r.SparePaid {
		return false
	}
	return c.PaidOnDevice
}

// HashHWID is the form a device id is stored and sent in: lowercase hex SHA-256.
func HashHWID(h string) string {
	s := sha256.Sum256([]byte(h))
	return hex.EncodeToString(s[:])
}

// Case is a trial account on a device another account had first.
type Case struct {
	Trial    User
	Previous User // the earliest other account that had the device before the trial
	Others   int  // further accounts on the device besides Previous
	Device   Device
	Hash     string
	// PaidOnDevice: another known account on the device (any, not only
	// Previous) is active and not trial-shaped, so a customer pays for it now.
	PaidOnDevice bool
}

// Allow is who is never reported: remnawave.abuse.allow_users / allow_tags.
type Allow struct {
	Users []int64
	Tags  []string
}

func (a Allow) has(u User) bool {
	return slices.Contains(a.Users, u.ID) || (u.Tag != "" && slices.Contains(a.Tags, u.Tag))
}

// Find lists the trial accounts that got a device another account had
// earlier, oldest device record first. done tells a (user, hash) already acted
// on, which is skipped.
func Find(r Rule, devices []Device, users map[int64]User, allow Allow, now time.Time, done func(user int64, hash string) bool) []Case {
	r = r.Effective()
	byHWID := map[string][]Device{}
	for _, d := range devices {
		if d.HWID != "" { // no id is no device: two empty ones are not one phone
			byHWID[d.HWID] = append(byHWID[d.HWID], d)
		}
	}
	var out []Case
	for _, d := range devices {
		trial, ok := users[d.UserID]
		if d.HWID == "" || !ok || !r.IsTrial(trial) || allow.has(trial) || now.Sub(d.CreatedAt) > r.Recent.D() {
			continue
		}
		hash := HashHWID(d.HWID)
		if done != nil && done(trial.ID, hash) {
			continue
		}
		accounts := map[int64]bool{trial.ID: true}
		var prev *Device
		paid := false
		for i, o := range byHWID[d.HWID] {
			if o.UserID == trial.ID {
				continue
			}
			accounts[o.UserID] = true
			u, known := users[o.UserID]
			if known && u.Status == "ACTIVE" && !r.IsTrial(u) {
				paid = true
			}
			if known && o.CreatedAt.Before(d.CreatedAt) &&
				(prev == nil || o.CreatedAt.Before(prev.CreatedAt)) {
				prev = &byHWID[d.HWID][i]
			}
		}
		if prev == nil || (r.IgnoreOver > 0 && len(accounts) > r.IgnoreOver) {
			continue
		}
		previous := users[prev.UserID]
		if allow.has(previous) {
			continue
		}
		out = append(out, Case{Trial: trial, Previous: previous, Others: len(accounts) - 2, Device: d, Hash: hash, PaidOnDevice: paid})
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if !a.Device.CreatedAt.Equal(b.Device.CreatedAt) {
			return a.Device.CreatedAt.Before(b.Device.CreatedAt)
		}
		return a.Trial.ID < b.Trial.ID
	})
	return out
}
