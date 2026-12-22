package engine

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/allow"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/learn"
)

func ssh(e *Engine, ip string, at time.Time, kind event.Kind, user, method string) {
	e.Handle(event.Event{Time: at, Source: event.SourceSSH, Kind: kind, IP: netip.MustParseAddr(ip), User: user, Method: method})
}

// v0.8.4: раз в час по одной попытке — баллы остывают, счёт за сутки помнит.
func TestSlowSSH(t *testing.T) {
	e, f, st := newEngine(t, "enforce")
	ip := netip.MustParseAddr("203.0.113.1")
	at := t0
	for i := 0; i < 19; i++ {
		ssh(e, ip.String(), at, event.SSHFail, "admin", "password")
		at = at.Add(70 * time.Minute)
	}
	if len(f.bans) != 0 {
		t.Fatal("за сутки меньше 20 попыток, а бан есть")
	}
	at = t0.Add(48 * time.Hour)
	for i := 0; i < 20; i++ {
		if len(f.bans) != 0 {
			t.Fatalf("бан раньше 20-й попытки: %d", i)
		}
		// Несуществующее имя sshd пишет двумя строками: это одна попытка.
		ssh(e, ip.String(), at, event.SSHInvalidUser, "x", "")
		ssh(e, ip.String(), at, event.SSHFail, "?x", "password")
		at = at.Add(65 * time.Minute)
	}
	if len(f.bans) != 1 {
		t.Fatal("медленный перебор не забанен")
	}
	if bs, _ := st.IPBans(ip.String()); !strings.Contains(bs[0].Reason, "не спеша: 20 попыток") {
		t.Fatalf("%+v", bs)
	}
	// Вход по ключу обнуляет счёт: это свой с опечатками.
	at = t0.Add(96 * time.Hour)
	for i := 0; i < 24; i++ {
		ssh(e, "203.0.113.2", at, event.SSHFail, "admin", "password")
		if i == 15 {
			ssh(e, "203.0.113.2", at, event.SSHAccepted, "admin", "publickey")
		}
		at = at.Add(55 * time.Minute)
	}
	if len(f.bans) != 1 {
		t.Fatal("забанен тот, кто входил по ключу")
	}
}

func tries(e *Engine, f *fw, ip string, at time.Time) int {
	a := netip.MustParseAddr(ip)
	delete(f.bans, a)
	for i := 1; i < 10; i++ {
		ssh(e, ip, at.Add(time.Duration(i)*time.Second), event.SSHFail, "root", "password")
		if _, ok := f.bans[a]; ok {
			return i
		}
	}
	return 0
}

// v0.8.4: вернувшийся после бана банится с меньшего числа попыток.
func TestRepeatOffender(t *testing.T) {
	e, f, _ := newEngine(t, "enforce")
	at := t0
	var got []int
	for i := 0; i < 5; i++ {
		e.Now = func() time.Time { return at }
		got = append(got, tries(e, f, "203.0.113.1", at))
		at = at.Add(8 * 24 * time.Hour / 2)
		e.mu.Lock()
		e.banned = map[netip.Addr]time.Time{}
		e.mu.Unlock()
	}
	if got[0] != 6 || got[1] != 5 || got[2] != 5 || got[3] != 4 || got[4] != 4 {
		t.Fatalf("попыток до бана: %v", got)
	}
	xs, err := e.Offenders(10)
	if err != nil || len(xs) != 1 || xs[0].Bans != 5 || !strings.Contains(xs[0].Reason, "прошлых банов: 4") {
		t.Fatalf("%v %+v", err, xs)
	}
	// Прошлое само по себе не банит и не помечает спокойного посетителя.
	at = at.Add(24 * time.Hour)
	e.Handle(event.Event{Time: at, Source: event.SourceWeb, Kind: event.WebHit, IP: netip.MustParseAddr("203.0.113.1"), Path: "/", Status: 200, Site: "example.com"})
	if st := e.Scorer.Get(netip.MustParseAddr("203.0.113.1")); st.Has("repeat") {
		t.Fatal("прошлое посчитано без нового нарушения")
	}
}

// Снятый руками бан — ошибка: ни срока, ни баллов, ни списка нарушителей.
func TestLiftedBanForgiven(t *testing.T) {
	e, f, st := newEngine(t, "enforce")
	ip := netip.MustParseAddr("203.0.113.1")
	tries(e, f, ip.String(), t0)
	e.Now = func() time.Time { return t0.Add(time.Minute) }
	if err := e.Unban(ip); err != nil {
		t.Fatal(err)
	}
	if n := st.BanCount(ip.String(), t0.Add(-time.Hour)); n != 0 {
		t.Fatalf("снятый бан посчитан: %d", n)
	}
	if n := tries(e, f, ip.String(), t0.Add(2*time.Hour)); n != 6 || f.bans[ip] != 10*time.Minute {
		t.Fatalf("после снятия: %d попыток, срок %v", n, f.bans[ip])
	}
	if xs, _ := e.Offenders(10); len(xs) != 0 {
		t.Fatalf("%+v", xs)
	}
}

func TestSeenOnOtherServer(t *testing.T) {
	e, f, _ := newEngine(t, "enforce")
	e.Learn.Cfg.Enabled = true
	ip := netip.MustParseAddr("203.0.113.1")
	e.Learn.Sighted([]learn.Sighting{{IP: ip.String(), Source: "rule:ssh_root", At: t0.Add(-time.Hour), Server: "vpn"}})
	if s := e.Learn.SightedOn(ip, t0); s != "vpn" {
		t.Fatalf("улика не принята: %q", s)
	}
	if n := tries(e, f, ip.String(), t0); n != 5 {
		t.Fatalf("попыток до бана: %d", n)
	}
	if s := e.Learn.SightedOn(ip, t0.Add(8*24*time.Hour)); s != "" {
		t.Fatal("улика не устаревает")
	}
}

func TestRemoveAllow(t *testing.T) {
	e, f, st := newEngine(t, "enforce")
	if err := e.AddAllow("0.0.0.0/0", "x"); err == nil {
		t.Fatal("принята сеть на весь мир")
	}
	if err := e.AddAllow("203.0.113.1", "дом"); err != nil {
		t.Fatal(err)
	}
	n := f.setups
	for cidr, want := range map[string]string{owner: "aegis.toml", "127.0.0.0/8": "встроенная", "192.0.2.9": "нет"} {
		if err := e.RemoveAllow(cidr); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", cidr, err)
		}
	}
	if err := e.RemoveAllow("203.0.113.1"); err != nil {
		t.Fatal(err)
	}
	if own, _ := e.Allow.Allowed(netip.MustParseAddr("203.0.113.1")); own || f.setups != n+1 {
		t.Fatal("запись осталась в силе")
	}
	if xs, _ := st.Allows(); len(xs) != 0 {
		t.Fatalf("после перезапуска вернётся: %v", xs)
	}
	if n := tries(e, f, "203.0.113.1", t0); n != 6 {
		t.Fatalf("убранный из списка не банится: %d", n)
	}
	src := map[allow.Source]bool{}
	for _, x := range e.Allow.Entries() {
		src[x.Source] = true
	}
	if !src[allow.Builtin] || !src[allow.Config] || src[allow.Panel] {
		t.Fatalf("%v", src)
	}
}
