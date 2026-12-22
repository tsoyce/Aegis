package engine

// v0.7 «Схемы» в движке: опыт в бою идёт в счёт, бан с его вкладом —
// короткий; предложения правил; осада удваивает вес хостинга.

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/learn"
	"github.com/tsoyce/aegis/internal/store"
)

var probes = []string{"/old/a.php", "/old/b.php", "/.hg/hgrc", "/.bzr/branch/branch.conf", "/_darcs/prefs/binaries"}

func learnEngine(t *testing.T, modes map[string]string) (*Engine, *fw, *store.Store, *time.Time) {
	t.Helper()
	cfg := config.Default()
	cfg.Mode = "enforce"
	cfg.DataDir = t.TempDir()
	cfg.Allow.CIDRs = []string{owner}
	cfg.Learn.Enabled = true
	cfg.Learn.MaxStep = 100
	cfg.Learn.GuardMin = 0 // данных в тесте мало: судим только по точности
	for k, v := range modes {
		cfg.Learn.Detectors[k] = v
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &fw{bans: map[netip.Addr]time.Duration{}}
	e, err := New(cfg, st, f)
	if err != nil {
		t.Fatal(err)
	}
	now := t0
	e.Now = func() time.Time { return now }
	if err := e.Setup(); err != nil {
		t.Fatal(err)
	}
	// Сутки: 30 сканеров из разных сетей пробуют пути, потом /.env (жёсткая причина).
	for i := 0; i < 30; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.18.%d.9", i))
		for j, p := range append(append([]string{}, probes...), "/.env") {
			e.Handle(event.Event{Time: t0.Add(time.Duration(i*10+j) * time.Second), Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: p, Status: 404})
		}
	}
	e.Flush()
	st2 := e.Learn.Sleep(t0.Add(22 * time.Hour))
	if st2.Active == 0 {
		t.Fatalf("модель пуста: %+v", st2)
	}
	now = t0.Add(25 * time.Hour)
	return e, f, st, &now
}

func TestLiveExperienceShortBan(t *testing.T) {
	e, f, st, now := learnEngine(t, map[string]string{learn.DetPaths: learn.ModeActive})
	ip := netip.MustParseAddr("203.0.113.40")
	// Адрес уже дважды был в бане: правилами ему полагался бы третий шаг лестницы.
	for k := 0; k < 2; k++ {
		st.AddBan(store.Ban{IP: ip.String(), At: now.Add(-time.Duration(k+2) * time.Hour), Until: now.Add(-time.Hour), Score: 90, Reason: "x", Applied: true, By: "auto"})
	}
	for _, p := range probes[:2] {
		e.Handle(event.Event{Time: *now, Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: p, Status: 404})
	}
	sn := e.IPSnapshot(ip)
	if sn.Learn.Live <= 0 || sn.Score < int(sn.Learn.Live) {
		t.Fatalf("опыт в бою не в счёте: %+v", sn)
	}
	// Перебор root: с опытом бан наступает раньше и короче.
	fails := 0
	for k := 0; k < 6 && f.bans[ip] == 0; k++ {
		e.Handle(event.Event{Time: now.Add(time.Duration(k) * time.Second), Source: event.SourceSSH, Kind: event.SSHFail, IP: ip, User: "root"})
		fails++
	}
	if fails >= 6 {
		t.Fatalf("опыт не ускорил бан: %d попыток, как у правил", fails)
	}
	if f.bans[ip] != e.Policy.Next(0) {
		t.Fatalf("бан с опытом: %s, ждали первую ступень %s", f.bans[ip], e.Policy.Next(0))
	}
	bs, _ := st.Bans(*now, true, 10)
	if len(bs) == 0 || !strings.Contains(bs[0].Reason, "опыт (+") {
		t.Fatalf("в причине бана нет опыта: %+v", bs)
	}
}

// Тень (по умолчанию) — тот же бан, что без опыта.
func TestShadowBanUnchanged(t *testing.T) {
	e, f, st, now := learnEngine(t, nil)
	ip := netip.MustParseAddr("203.0.113.41")
	for k := 0; k < 2; k++ {
		st.AddBan(store.Ban{IP: ip.String(), At: now.Add(-time.Duration(k+2) * time.Hour), Until: now.Add(-time.Hour), Score: 90, Reason: "x", Applied: true, By: "auto"})
	}
	for _, p := range probes[:2] {
		e.Handle(event.Event{Time: *now, Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: p, Status: 404})
	}
	for k := 0; k < 10 && f.bans[ip] == 0; k++ {
		e.Handle(event.Event{Time: now.Add(time.Duration(k) * time.Second), Source: event.SourceSSH, Kind: event.SSHFail, IP: ip, User: "root"})
	}
	if f.bans[ip] != e.Policy.Next(2) {
		t.Fatalf("тень изменила срок: %s", f.bans[ip])
	}
}

func TestProposals(t *testing.T) {
	e, _, _, now := learnEngine(t, nil)
	rules := map[string]bool{}
	for _, p := range e.Proposals() {
		rules[p.Rule] = true
	}
	for _, want := range []string{"/.hg/", "/.bzr/", "/_darcs/", "=/old/a.php"} {
		if !rules[want] {
			t.Fatalf("нет предложения %s: %v", want, rules)
		}
	}
	if rules["/.env"] {
		t.Fatal("/.env уже в правилах — не предлагать")
	}
	if err := e.DecideRule("/.hg/", "accept", "test"); err != nil {
		t.Fatal(err)
	}
	if err := e.DecideRule("=/old/a.php", "reject", "test"); err != nil {
		t.Fatal(err)
	}
	for _, p := range e.Proposals() {
		if p.Rule == "/.hg/" || p.Rule == "=/old/a.php" {
			t.Fatalf("решённое предлагается снова: %s", p.Rule)
		}
	}
	// Отклонённое правилом не стало.
	rej := netip.MustParseAddr("203.0.113.44")
	e.Handle(event.Event{Time: *now, Source: event.SourceWeb, Kind: event.WebHit, IP: rej, Path: "/old/a.php", Status: 404})
	if sn := e.IPSnapshot(rej); len(sn.Reasons) > 0 {
		t.Fatalf("отклонённое предложение действует: %+v", sn.Reasons)
	}
	// Принятое правило ловит новый адрес.
	ip := netip.MustParseAddr("203.0.113.42")
	e.Handle(event.Event{Time: *now, Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: "/.hg/store", Status: 404})
	if sn := e.IPSnapshot(ip); sn.Score < int(e.Cfg.Score.Weights.Scanner) {
		t.Fatalf("правило не работает: %+v", sn)
	}
	// Снять решение — правило уходит, предложение возвращается.
	if err := e.DecideRule("/.hg/", "", "test"); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	covered := e.Scorer.Covers("/.hg/hgrc")
	e.mu.Unlock()
	if covered {
		t.Fatal("правило не убрано")
	}
	if err := e.DecideRule("rm -rf /", "accept", "x"); err == nil {
		t.Fatal("мусор принят как правило")
	}
}

// Осада в бою: «сеть хостинга» весит вдвое.
func TestSiegeDoublesDC(t *testing.T) {
	e, _, _, now := learnEngine(t, map[string]string{learn.DetSiege: learn.ModeActive})
	e.Scorer.Geo = func(netip.Addr) (string, bool) { return "AS64500 Example", true }
	e.Scorer.DCBoost = func(time.Time) float64 { return 2 }
	ip := netip.MustParseAddr("203.0.113.43")
	e.Handle(event.Event{Time: *now, Source: event.SourceSSH, Kind: event.SSHFail, IP: ip, User: "root"})
	var dc float64
	for _, r := range e.IPSnapshot(ip).Reasons {
		if r.Key == "dc" {
			dc = r.Points
		}
	}
	if dc < 2*e.Cfg.Score.Weights.DataCenter-0.5 {
		t.Fatalf("вес хостинга при осаде: %.1f", dc)
	}
}
