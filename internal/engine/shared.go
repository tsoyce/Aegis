package engine

// v0.8.2 «Общие настройки»: второй сервер применяет настройки основной
// панели на ходу, без перезапуска и без правки aegis.toml.

import (
	"time"

	"github.com/tsoyce/aegis/internal/allow"
	"github.com/tsoyce/aegis/internal/score"
)

// SharedNote — пометка записей белого списка, пришедших с основного сервера.
const SharedNote = "с основного сервера"

// SetScoring меняет пороги, веса, остывание и лестницу банов.
func (e *Engine) SetScoring(t score.Thresholds, w score.Weights, halfLife time.Duration, steps []time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Scorer.T, e.Scorer.W, e.Scorer.HalfLife = t, w, halfLife
	e.Policy.Steps = append([]time.Duration(nil), steps...)
}

// SetSharedAllow заменяет общий белый список. Свои записи сервера остаются.
func (e *Engine) SetSharedAllow(cidrs []string) error {
	if err := e.Allow.SetGroup(allow.Main, SharedNote, cidrs); err != nil {
		return err
	}
	if e.Enforcing() {
		return e.Setup()
	}
	return nil
}

// Scoring — действующие пороги, веса, остывание и лестница (для основной
// панели, которая их раздаёт).
func (e *Engine) Scoring() (score.Thresholds, score.Weights, time.Duration, []time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.Scorer.T, e.Scorer.W, e.Scorer.HalfLife, append([]time.Duration(nil), e.Policy.Steps...)
}
