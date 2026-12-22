package web

// v0.8.2 «Общие настройки»: основная панель собирает и раздаёт, второй
// сервер применяет. Протокол и границы — internal/bridge/settings.go.

import (
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/bridge"
	"github.com/tsoyce/aegis/internal/engine"
)

// sharedSettings — общие настройки этой (основной) панели.
func (s *Server) sharedSettings() bridge.Settings {
	var st bridge.Settings
	seen := map[string]bool{}
	add := func(c string) {
		if c != "" && !seen[c] {
			seen[c] = true
			st.Allow = append(st.Allow, c)
		}
	}
	for _, c := range s.E.Cfg.Allow.CIDRs {
		add(c)
	}
	if extra, err := s.S.Allows(); err == nil {
		for _, a := range extra {
			if a[1] != engine.SharedNote {
				add(a[0])
			}
		}
	}
	for _, r := range s.E.RulePaths() {
		if r.State == "accept" || r.State == "reject" {
			st.Rules = append(st.Rules, bridge.RuleSync{Path: r.Path, State: r.State})
		}
	}
	t, w, hl, steps := s.E.Scoring()
	st.Thresholds, st.Weights, st.HalfLife = t, w, hl.String()
	for _, d := range steps {
		st.BanSteps = append(st.BanSteps, d.String())
	}
	st.At = time.Now().UTC()
	return st
}

// settingsFor — настройки в ответ серверу name, если они ему нужны.
func (s *Server) settingsFor(name string) *bridge.Settings {
	seen, ok := s.Bridge.Get(name)
	if !ok || !seen.Snap.Follow {
		return nil
	}
	var secret string
	for _, p := range s.E.Cfg.Bridge.Peers {
		if p.Name == name {
			secret = p.Secret
		}
	}
	st := s.sharedSettings()
	st.Seal(secret, name)
	if st.Version == seen.Snap.SettingsVersion && seen.Snap.SettingsErr == "" {
		return nil
	}
	return &st
}

// sharedWho — чьё решение: пришло с основного сервера.
const sharedWho = "основной сервер"

// applyShared — второй сервер применяет настройки основной.
func (s *Server) applyShared(st bridge.Settings) error {
	steps := make([]time.Duration, 0, len(st.BanSteps))
	for _, v := range st.BanSteps {
		d, err := time.ParseDuration(v)
		if err != nil {
			return err
		}
		steps = append(steps, d)
	}
	hl, err := time.ParseDuration(st.HalfLife)
	if err != nil {
		return err
	}
	if err := s.E.SetSharedAllow(st.Allow); err != nil {
		return err
	}
	s.E.SetScoring(st.Thresholds, st.Weights, hl, steps)
	local := map[string]string{}
	for _, r := range s.E.RulePaths() {
		local[r.Path] = r.State
	}
	var errs []string
	// v0.8.4: правило, забытое на основном, забывается и здесь. Решения,
	// принятые на этом сервере руками, не трогаем.
	keep := map[string]bool{}
	for _, r := range st.Rules {
		keep[r.Path] = true
	}
	for _, r := range s.E.RulePaths() {
		if r.Who == sharedWho && !keep[r.Path] {
			if err := s.E.DecideRule(r.Path, "", sharedWho); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	for _, r := range st.Rules {
		if local[r.Path] == r.State {
			continue
		}
		if err := s.E.DecideRule(r.Path, r.State, sharedWho); err != nil {
			errs = append(errs, err.Error())
		}
	}
	note := "общие настройки основного сервера применены"
	if len(errs) > 0 {
		// Правило, которое этот сервер не принял (например, файл браузеров),
		// не отменяет остальные настройки и не повторяется каждую минуту.
		note += "; не приняты правила: " + strings.Join(errs, "; ")
	}
	s.E.Audit("мост", "shared_settings", st.Version, note)
	return nil
}
