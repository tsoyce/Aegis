package learn

import (
	"sort"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/store"
)

// Metrics — качество опыта за окно (docs/LEARNING.md, «Метрики качества»).
type Metrics struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Raised — адресов, которым опыт добавил бы ≥ RaiseAt.
	Raised int `json:"raised"`
	// Confirmed — из них за ±24 ч независимо подтверждены правилами, сайтом или человеком.
	Confirmed int     `json:"confirmed"`
	Precision float64 `json:"precision"` // Confirmed / Raised
	// FalseSafe — поднятые среди своих (сильная хорошая метка): должно быть 0.
	FalseSafe int `json:"false_safe"`
	// FalseTenure — поднятые среди гостей со стажем.
	FalseTenure int `json:"false_tenure"`
	// Early — подтверждённые, которых опыт узнал раньше правил.
	Early int `json:"early"`
	// LeadMedian — медиана запросов между «опыт поднял» и подтверждением.
	LeadMedian int `json:"lead_median"`
	// Coverage — доля забаненных правилами, кого опыт поднял раньше бана.
	Banned   int     `json:"banned"`
	Covered  int     `json:"covered"`
	Coverage float64 `json:"coverage"`
}

// Compute считает метрики по журналам за [from, to].
func Compute(sh []store.LearnShadow, ls []store.LearnLabel, from, to time.Time) Metrics {
	m := Metrics{From: from, To: to}
	raised := map[string]store.LearnShadow{}
	for _, s := range sh {
		if s.At.Before(from) || s.At.After(to) {
			continue
		}
		if r, ok := raised[s.IP]; !ok || s.At.Before(r.At) {
			raised[s.IP] = s
		}
	}
	by := map[string][]store.LearnLabel{}
	attacked := map[string]bool{}
	for _, l := range ls {
		by[l.IP] = append(by[l.IP], l)
		if l.Bad && strings.HasPrefix(l.Source, "rule:") {
			attacked[l.IP] = true
		}
	}
	var leads []int
	for ip, r := range raised {
		m.Raised++
		conf, before, after, lead := false, false, false, 0
		safe, tenure := false, false
		for _, l := range by[ip] {
			switch {
			case l.Bad && l.At.Sub(r.At) <= 24*time.Hour && r.At.Sub(l.At) <= 24*time.Hour:
				conf = true
				if l.At.Before(r.At) {
					before = true // правила узнали раньше опыта
				} else if d := l.Hits - r.Hits; !after || d < lead {
					after, lead = true, d
				}
			case !l.Bad && l.Weight >= 0.8 && !(l.Source == "bot_ok" && attacked[ip]):
				// v0.8.3: «поисковик», пойманный правилами, своим не считается.
				safe = true
			case !l.Bad && l.Source == "tenure":
				tenure = true
			}
		}
		early := conf && after && !before
		if conf {
			m.Confirmed++
		}
		if early {
			m.Early++
			if lead < 0 {
				lead = 0
			}
			leads = append(leads, lead)
		}
		if safe {
			m.FalseSafe++
		}
		if tenure {
			m.FalseTenure++
		}
	}
	if m.Raised > 0 {
		m.Precision = float64(m.Confirmed) / float64(m.Raised)
	}
	if len(leads) > 0 {
		sort.Ints(leads)
		m.LeadMedian = leads[len(leads)/2]
	}
	firstBan := map[string]time.Time{}
	for _, l := range ls {
		if l.Bad && l.Source == "ban" && !l.At.Before(from) && !l.At.After(to) {
			if t, ok := firstBan[l.IP]; !ok || l.At.Before(t) {
				firstBan[l.IP] = l.At
			}
		}
	}
	for ip, t := range firstBan {
		m.Banned++
		if r, ok := raised[ip]; ok && r.At.Before(t) {
			m.Covered++
		}
	}
	if m.Banned > 0 {
		m.Coverage = float64(m.Covered) / float64(m.Banned)
	}
	return m
}

// Status — состояние слоя для панели и `aegis learn status`.
type Status struct {
	Enabled   bool              `json:"enabled"`
	Detectors map[string]string `json:"detectors"`
	Cap       float64           `json:"cap"`
	Model     int               `json:"model"`
	ModelAt   time.Time         `json:"model_at"`
	NextSleep time.Time         `json:"next_sleep"`
	Features  int               `json:"features"`
	Active    int               `json:"active_keys"`
	Visitors  int               `json:"visitors"`
	Pending   int               `json:"pending_labels"`
	Safe      int               `json:"safe"`
	Metrics   *Metrics          `json:"metrics_14d,omitempty"`
}

// Status; с хранилищем — ещё и метрики за 14 дней.
func (l *Learner) Status(now time.Time) Status {
	s := Status{Enabled: l.Cfg.Enabled, Cap: l.Cfg.Cap, Detectors: map[string]string{}}
	for _, d := range Detectors {
		s.Detectors[d] = l.mode(d)
	}
	if !l.Cfg.Enabled {
		return s
	}
	s.NextSleep = l.NextSleep(now)
	l.mu.Lock()
	s.Model, s.ModelAt = l.model.Version, l.model.At
	s.Features, s.Active, s.Visitors, s.Pending, s.Safe = len(l.feats), len(l.model.Points), len(l.ips), len(l.pend), len(l.safe)
	l.mu.Unlock()
	if l.Store != nil {
		from := now.Add(-14 * 24 * time.Hour)
		sh, err1 := l.Store.LearnShadows(from)
		ls, err2 := l.Store.LearnLabels(from.Add(-24*time.Hour), false)
		if err1 == nil && err2 == nil {
			m := Compute(sh, ls, from, now)
			s.Metrics = &m
		}
	}
	return s
}

// Top — признаки с наибольшими баллами в действующем снимке.
type TopFeature struct {
	Key string `json:"key"`
	Det string `json:"detector"`
	Point
	Text string `json:"text"`
}

func (l *Learner) Top(n int) []TopFeature {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]TopFeature, 0, len(l.model.Points))
	for k, p := range l.model.Points {
		out = append(out, TopFeature{Key: k, Det: detector(k), Point: p, Text: text(k, p)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].P != out[j].P {
			return out[i].P > out[j].P
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
