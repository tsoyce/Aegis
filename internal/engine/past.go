package engine

// v0.8.4: память о нарушителях. Кого уже банили или видели в атаке на другом
// сервере, тот начинает не с нуля.

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/learn"
	"github.com/tsoyce/aegis/internal/store"
)

// past — добавка за прошлое адреса. Сама по себе она не банит: появляется
// только вместе с новой плохой причиной. Зовётся оценщиком под e.mu.
func (e *Engine) past(ip netip.Addr, now time.Time) (float64, string) {
	w := e.Cfg.Ban.Repeat
	if w <= 0 {
		return 0, ""
	}
	// Детектор «Рецидив» опыта в совете или бою говорит о том же: дважды за
	// одно не считать.
	if e.Cfg.Learn.Enabled && liveMode(e.Learn.Mode(learn.DetRecidive)) && e.Learn.Frozen() == "" {
		return 0, ""
	}
	var pts float64
	var why []string
	if e.Store != nil {
		if n := e.Store.BanCount(ip.String(), now.Add(-e.Policy.Memory)); n > 0 {
			pts += w * float64(min(n, 3))
			why = append(why, fmt.Sprintf("прошлых банов: %d", n))
		}
	}
	if srv := e.Learn.SightedOn(ip, now); srv != "" {
		pts += w
		why = append(why, "атаковал сервер "+srv)
	}
	return pts, "уже известен: " + strings.Join(why, ", ")
}

// Offender — повторный нарушитель для показа.
type Offender struct {
	store.Offender
	Active  bool   // бан действует сейчас
	Server  string // на каком ещё сервере замечен за неделю
	Country string
}

// Offenders — кого банили не меньше двух раз за срок памяти, частые первыми.
func (e *Engine) Offenders(limit int) ([]Offender, error) {
	now := e.Now()
	xs, err := e.Store.Offenders(now.Add(-e.Policy.Memory), limit)
	if err != nil {
		return nil, err
	}
	out := make([]Offender, 0, len(xs))
	for _, x := range xs {
		o := Offender{Offender: x, Active: x.Until.After(now)}
		if ip, err := netip.ParseAddr(x.IP); err == nil {
			o.Server = e.Learn.SightedOn(ip, now)
			o.Country = e.Geo.Lookup(ip).String()
		}
		out = append(out, o)
	}
	return out, nil
}

func liveMode(m string) bool { return m == learn.ModeAdvise || m == learn.ModeActive }
