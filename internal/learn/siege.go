package learn

// v0.7 «Схемы»: время сервера и «осада». Aegis считает различные атакующие
// адреса в каждом часе и помнит 14 дней. Когда в текущем часе их больше
// нормы этого часа суток так, что случайностью это не объяснить (хвост
// Пуассона p < 0,001, не меньше 10 адресов и вдвое выше нормы), — осада:
// до конца следующего часа вес причины «сеть хостинга» удваивается (в бою)
// или только пишется «было бы» (в тени). Пороги банов не меняются: свои
// гости живут не в хостингах.

import (
	"fmt"
	"math"
	"net/netip"
	"time"

	"github.com/tsoyce/aegis/internal/store"
)

const (
	siegeP       = 0.001
	siegeMin     = 10
	siegeKeep    = 14 * 24 // часов истории
	siegeNeed    = 72      // часов истории, раньше — осады не бывает
	siegeMaxCur  = 100_000
	siegeHoldFor = time.Hour
)

type siege struct {
	hour    int64 // текущий час (unix/3600)
	cur     map[netip.Addr]struct{}
	hist    map[int64]int // час → различных атакующих
	until   time.Time     // осада до
	started time.Time
	peak    int
	norm    float64
	outH    []store.LearnHour
}

// SiegeState — для панели и счёта.
type SiegeState struct {
	Mode    string    `json:"mode"`
	On      bool      `json:"on"`
	Until   time.Time `json:"until,omitempty"`
	Started time.Time `json:"started,omitempty"`
	Now     int       `json:"now"`  // атакующих в текущем часе
	Norm    float64   `json:"norm"` // норма этого часа суток
	Peak    int       `json:"peak,omitempty"`
	Hours   int       `json:"hours"` // часов истории
	Ready   bool      `json:"ready"` // истории хватает
}

func hourOf(t time.Time) int64 { return t.Unix() / 3600 }

// norm — средняя по тому же часу суток (UTC) за прошлые дни истории.
// Мало истории — по всем часам.
func (s *siege) normFor(h int64) float64 {
	var sum, n float64
	for d := int64(1); d <= siegeKeep/24; d++ {
		if c, ok := s.hist[h-24*d]; ok {
			sum += float64(c)
			n++
		}
	}
	if n >= 3 {
		return sum / n
	}
	sum, n = 0, 0
	for k, c := range s.hist {
		if k < h {
			sum += float64(c)
			n++
		}
	}
	if n == 0 {
		return 0
	}
	return sum / n
}

// poissonTail — P(X ≥ k) при среднем lam.
func poissonTail(k int, lam float64) float64 {
	if lam <= 0 {
		if k > 0 {
			return 0
		}
		return 1
	}
	sum, term := 0.0, math.Exp(-lam)
	for i := 0; i < k; i++ {
		sum += term
		term *= lam / float64(i+1)
	}
	return math.Max(0, 1-sum)
}

func (s *siege) roll(t time.Time) {
	h := hourOf(t)
	if s.hour == 0 {
		s.hour = h
	}
	if h <= s.hour {
		return
	}
	s.hist[s.hour] = len(s.cur)
	s.outH = append(s.outH, store.LearnHour{Hour: s.hour, N: len(s.cur)})
	// Пустые часы между — тоже история (ноль атакующих).
	for x := s.hour + 1; x < h && h-x <= siegeKeep; x++ {
		s.hist[x] = 0
	}
	for k := range s.hist {
		if k < h-siegeKeep {
			delete(s.hist, k)
		}
	}
	s.hour, s.cur = h, map[netip.Addr]struct{}{}
}

// Attack — адрес только что получил атакующую причину правил (перебор SSH,
// сканер). Свои сюда не попадают: их зовущий не передаёт.
func (l *Learner) Attack(ip netip.Addr, t time.Time) {
	if !l.Cfg.Enabled || l.Cfg.Mode(DetSiege) == ModeOff || !ip.IsValid() {
		return
	}
	l.mu.Lock()
	s := &l.siege
	s.roll(t)
	if len(s.cur) < siegeMaxCur {
		s.cur[ip] = struct{}{}
	}
	k := len(s.cur)
	var fire func()
	if len(s.hist) >= siegeNeed && k >= siegeMin {
		norm := s.normFor(s.hour)
		if float64(k) >= 2*norm && poissonTail(k, norm) < siegeP {
			end := time.Unix((s.hour+1)*3600, 0).Add(siegeHoldFor)
			if !t.Before(s.until) {
				s.started, s.peak, s.norm = t, k, norm
				if l.OnSiege != nil {
					cb, active := l.OnSiege, l.Cfg.Mode(DetSiege) == ModeActive
					fire = func() { cb(true, k, norm, active) }
				}
			}
			if end.After(s.until) {
				s.until = end
			}
			if k > s.peak {
				s.peak = k
			}
		}
	}
	l.mu.Unlock()
	if fire != nil {
		fire()
	}
}

// Siege — идёт ли осада в момент t и действует ли она на счёт.
func (l *Learner) Siege(t time.Time) (on, active bool) {
	if !l.Cfg.Enabled || l.Cfg.Mode(DetSiege) == ModeOff {
		return false, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	on = t.Before(l.siege.until)
	return on, on && l.Cfg.Mode(DetSiege) == ModeActive
}

// SiegeInfo — состояние для панели.
func (l *Learner) SiegeInfo(t time.Time) SiegeState {
	st := SiegeState{Mode: l.Cfg.Mode(DetSiege)}
	if !l.Cfg.Enabled {
		st.Mode = ModeOff
		return st
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	s := &l.siege
	s.roll(t)
	st.Now, st.Norm, st.Hours = len(s.cur), round1(s.normFor(hourOf(t))), len(s.hist)
	st.Ready = st.Hours >= siegeNeed
	if t.Before(s.until) {
		st.On, st.Until, st.Started, st.Peak = true, s.until, s.started, s.peak
	}
	return st
}

// SiegeText — одна строка для журнала и Telegram.
func SiegeText(k int, norm float64, active bool) string {
	eff := "вес «сеть хостинга» удвоен до конца следующего часа"
	if !active {
		eff = "в тени: вес «сеть хостинга» был бы удвоен"
	}
	return fmt.Sprintf("Осада: %d атакующих адресов за час при норме %.1f — %s.", k, norm, eff)
}

// loadHours поднимает историю часов из хранилища. Зовущий держит mu.
func (s *siege) load(hs []store.LearnHour, now time.Time) {
	h := hourOf(now)
	for _, x := range hs {
		if x.Hour >= h-siegeKeep && x.Hour < h {
			s.hist[x.Hour] = x.N
		}
	}
	// Дыры между записанными часами — простой агента, а не тишина: нулями
	// их не заполняем, чтобы норма не занижалась.
}
