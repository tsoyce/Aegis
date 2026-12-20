package learn

// v0.8 «Суждение»: режимы детекторов из панели. Раньше режим жил только в
// aegis.toml, и перевести детектор из тени в совет можно было лишь правкой
// файла на сервере. Теперь панель ставит режим поверх файла; выбор хранится
// в data_dir и переживает перезапуск. Совет и бой включаются, только если
// страж качества их не заморозил: человек решает, но не вслепую.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// ModeChange — одна смена режима (для журнала действий).
type ModeChange struct {
	Det, From, To string
}

// mode — действующий режим: выбор панели поверх aegis.toml. Без замка: читается
// и под l.mu, и снаружи.
func (l *Learner) mode(det string) string {
	if p := l.modes.Load(); p != nil {
		if m, ok := (*p)[det]; ok {
			return m
		}
	}
	return l.Cfg.Mode(det)
}

// Mode — действующий режим детектора.
func (l *Learner) Mode(det string) string { return l.mode(det) }

// Overridden — режим детектора выбран в панели, а не в aegis.toml.
func (l *Learner) Overridden(det string) bool {
	if p := l.modes.Load(); p != nil {
		_, ok := (*p)[det]
		return ok
	}
	return false
}

// ErrFrozen — страж качества не пускает совет и бой.
var ErrFrozen = errors.New("заморожено стражем качества")

// SetMode — режим детектора из панели. Пустой mode — вернуть режим из
// aegis.toml. Совет и бой — только при незамороженной модели; волна атак
// от точности модели не зависит и включается в бой без стража.
func (l *Learner) SetMode(det, mode string) (ModeChange, error) {
	known := false
	for _, d := range Detectors {
		known = known || d == det
	}
	if !known {
		return ModeChange{}, fmt.Errorf("детектор %q неизвестен", det)
	}
	ch := ModeChange{Det: det, From: l.mode(det)}
	if mode != "" {
		c := Config{Detectors: map[string]string{det: mode}}
		if err := c.validModes(); err != nil {
			return ch, err
		}
		if det != DetSiege && (mode == ModeAdvise || mode == ModeActive) {
			if f := l.Frozen(); f != "" {
				return ch, fmt.Errorf("%w: %s", ErrFrozen, f)
			}
		}
	}
	next := map[string]string{}
	if p := l.modes.Load(); p != nil {
		for k, v := range *p {
			next[k] = v
		}
	}
	if mode == "" || mode == l.Cfg.Mode(det) {
		delete(next, det)
	} else {
		next[det] = mode
	}
	if err := l.saveModes(next); err != nil {
		return ch, err
	}
	l.modes.Store(&next)
	ch.To = l.mode(det)
	return ch, nil
}

type modesFile struct {
	Modes map[string]string `json:"modes"`
	At    time.Time         `json:"at"`
}

func (l *Learner) saveModes(m map[string]string) error {
	if l.ModesFile == "" {
		return nil
	}
	b, _ := json.MarshalIndent(modesFile{Modes: m, At: time.Now().UTC()}, "", "  ")
	tmp := l.ModesFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, l.ModesFile)
}

// LoadModes — выбор панели после перезапуска. Битый файл или неверный режим
// не валят запуск: остаётся режим из aegis.toml.
func (l *Learner) LoadModes() error {
	if l.ModesFile == "" {
		return nil
	}
	b, err := os.ReadFile(l.ModesFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var f modesFile
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("%s: %w", l.ModesFile, err)
	}
	m := map[string]string{}
	for d, v := range f.Modes {
		c := Config{Detectors: map[string]string{d: v}}
		if _, ok := detCap[d]; !ok || c.validModes() != nil {
			continue
		}
		m[d] = v
	}
	l.modes.Store(&m)
	return nil
}
