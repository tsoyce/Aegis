package learn

// v0.8 «Суждение»: откат и закрепление снимка, заморозка при резком сдвиге.
// Опыт меняется раз в ночь и не больше MaxStep на признак, но признаков
// тысячи: одна плохая ночь (чужая волна на общий сайт, сломанная разметка)
// может поднять сразу сотни ключей. Такой снимок не идёт в дело сам — он
// закрепляет прежний и зовёт человека. Человек может и сам откатить модель
// к любому из пяти хранимых снимков.

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/tsoyce/aegis/internal/store"
)

const (
	driftMinKeys = 20  // меньше действующих ключей — рано судить о сдвиге
	driftKeys    = 2.0 // ключей стало больше чем вдвое (+ driftSlackK)
	driftSlackK  = 20
	driftMass    = 2.0 // сумма баллов выросла больше чем вдвое (+ driftSlackM)
	driftSlackM  = 100
)

func mass(ps map[string]Point) float64 {
	var s float64
	for _, p := range ps {
		s += p.P
	}
	return s
}

// driftOf — почему новый снимок слишком не похож на прежний ("" — похож).
func driftOf(prev, next Model) string {
	pk, nk := len(prev.Points), len(next.Points)
	if pk < driftMinKeys {
		return ""
	}
	if float64(nk) > driftKeys*float64(pk)+driftSlackK {
		return fmt.Sprintf("действующих признаков %d вместо %d", nk, pk)
	}
	if pm, nm := mass(prev.Points), mass(next.Points); nm > driftMass*pm+driftSlackM {
		return fmt.Sprintf("сумма баллов %.0f вместо %.0f", nm, pm)
	}
	return ""
}

// pinPoints — баллы признаков снова как в закреплённом снимке: счётчики
// копятся, а шаг MaxStep после снятия закрепления идёт от них. Зовущий держит mu.
func (l *Learner) pinPoints(ps map[string]Point) {
	for k, f := range l.feats {
		p := ps[k].P
		if f.pts != p {
			f.pts, f.dirty = p, true
		}
	}
}

// HoldInfo — закреплён ли снимок и с какого времени.
func (l *Learner) HoldInfo() (string, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.model.Hold, l.model.HoldAt
}

// ModelVersion — снимок для экрана «Опыт».
type ModelVersion struct {
	Version int
	At      time.Time
	Active  int
	Mass    float64
	Current bool
}

// Versions — хранимые снимки (новые сверху).
func (l *Learner) Versions() ([]ModelVersion, error) {
	if l.Store == nil {
		return nil, nil
	}
	vs, err := l.Store.LearnVersions()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	cur := l.model.Version
	l.mu.Unlock()
	var out []ModelVersion
	for _, v := range vs {
		body, at, err := l.Store.LearnModel(v)
		if err != nil {
			continue
		}
		var m Model
		if json.Unmarshal(body, &m) != nil {
			continue
		}
		out = append(out, ModelVersion{Version: v, At: at, Active: len(m.Points), Mass: math.Round(mass(m.Points)), Current: v == cur})
	}
	return out, nil
}

var errSleeping = errors.New("опыт как раз пересчитывается — попробуйте через минуту")

// Rollback — вернуть баллы и кампании снимка version и закрепить их. Снимок
// записывается новой версией: история откатов видна, ночь его не перепишет.
func (l *Learner) Rollback(version int, who string, now time.Time) (int, error) {
	if l.Store == nil {
		return 0, errors.New("нет хранилища")
	}
	body, _, err := l.Store.LearnModel(version)
	if err != nil {
		return 0, fmt.Errorf("снимка %d нет (хранятся пять последних)", version)
	}
	var old Model
	if err := json.Unmarshal(body, &old); err != nil || old.Points == nil {
		return 0, fmt.Errorf("снимок %d не читается", version)
	}
	l.mu.Lock()
	if l.sleeping {
		l.mu.Unlock()
		return 0, errSleeping
	}
	m := Model{Version: l.model.Version + 1, At: now, Points: old.Points, Campaigns: old.Campaigns,
		NextCamp: max(l.model.NextCamp, old.NextCamp), Frozen: l.model.Frozen,
		Hold: fmt.Sprintf("откат к снимку %d (%s)", version, who), HoldAt: now}
	l.model = m
	l.pinPoints(m.Points)
	err = l.saveLocked()
	l.mu.Unlock()
	return m.Version, err
}

// SetHold — закрепить действующий снимок (why) или снять закрепление ("").
func (l *Learner) SetHold(why string, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sleeping {
		return errSleeping
	}
	l.model.Hold, l.model.HoldAt, l.model.Accepted = why, now, why == ""
	if why == "" {
		l.model.HoldAt = time.Time{}
	}
	return l.saveLocked()
}

// saveLocked — снимок и признаки сразу в базу. Зовущий держит mu.
func (l *Learner) saveLocked() error {
	if l.Store == nil {
		return nil
	}
	var dirty []store.LearnFeature
	for k, f := range l.feats {
		if f.dirty {
			dirty = append(dirty, store.LearnFeature{Key: k, Bad: f.bad, Seen: f.seen, Good: f.good, Hosting: f.hosting, Pts: f.pts})
			f.dirty = false
		}
	}
	body, err := json.Marshal(l.model)
	if err != nil {
		return err
	}
	return l.Store.LearnSave(dirty, nil, l.model.Version, l.model.At, body)
}
