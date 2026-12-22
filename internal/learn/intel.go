package learn

// v0.7 «Общий опыт»: улики между серверами (docs/BRIDGE.md, «Общий опыт»).
// Свои жёсткие и ручные метки уходят по мосту; чужие приходят сюда и
// становятся меткой «peer:<сервер>» силой 0,8 и причиной в детекторе
// рецидива «замечен на сервере …». Свои адреса (белый список, свои сети,
// вход по ключу) чужих улик не получают.

import (
	"fmt"
	"net/netip"
	"time"
)

const (
	maxIntelQ  = 1000
	maxSighted = 50_000
	sightedFor = 7 * 24 * time.Hour
	sightedPts = 10.0
	peerWeight = 0.8
)

// Sighting — улика: адрес, причина, когда и где.
type Sighting struct {
	IP     string
	Source string
	At     time.Time
	Server string
}

// TakeIntel — до n свежих своих улик для снимка моста.
func (l *Learner) TakeIntel(n int) []Sighting {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > len(l.intelQ) {
		n = len(l.intelQ)
	}
	out := append([]Sighting(nil), l.intelQ[:n]...)
	l.intelQ = append(l.intelQ[:0], l.intelQ[n:]...)
	return out
}

// IntelBack — снимок не дошёл: улики обратно в начало очереди.
func (l *Learner) IntelBack(xs []Sighting) {
	l.mu.Lock()
	defer l.mu.Unlock()
	q := append(append([]Sighting(nil), xs...), l.intelQ...)
	if len(q) > maxIntelQ {
		q = q[:maxIntelQ]
	}
	l.intelQ = q
}

// Sighted — улики других серверов. Возвращает, сколько принято.
func (l *Learner) Sighted(xs []Sighting) int {
	if !l.Cfg.Enabled {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, x := range xs {
		ip, err := netip.ParseAddr(x.IP)
		if err != nil || x.Server == "" || l.isSafe(ip) != "" {
			continue
		}
		ip = ip.Unmap()
		if old, ok := l.sighted[ip]; ok && !x.At.After(old.At) {
			continue
		}
		if len(l.sighted) >= maxSighted {
			l.pruneSighted(x.At)
			if len(l.sighted) >= maxSighted {
				continue
			}
		}
		l.sighted[ip] = x
		l.label(ip, true, peerWeight, "peer:"+x.Server, x.At)
		n++
	}
	return n
}

func (l *Learner) pruneSighted(now time.Time) {
	for ip, s := range l.sighted {
		if now.Sub(s.At) > sightedFor {
			delete(l.sighted, ip)
		}
	}
}

var sourceTexts = map[string]string{
	"rule:ssh_root": "перебор root по SSH", "rule:scan": "искал уязвимости",
	"rule:fake_bot": "поддельный поисковик", "rule:app_signup_bot": "бот на регистрации",
	"rule:app_blocked": "закрыт правилом сайта", "manual": "забанен вручную",
}

func sourceText(s string) string {
	if t := sourceTexts[s]; t != "" {
		return t
	}
	if s == "" {
		return "плохой адрес"
	}
	return s
}

func ago(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d мин", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d ч", int(d.Hours()))
	}
	return fmt.Sprintf("%d сут", int(d.Hours()/24))
}

// SightedOn — v0.8.4: на каком сервере моста адрес недавно поймали на атаке.
func (l *Learner) SightedOn(ip netip.Addr, now time.Time) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s, ok := l.sighted[ip]; ok && now.Sub(s.At) <= sightedFor && !s.At.After(now.Add(5*time.Minute)) {
		return s.Server
	}
	return ""
}
