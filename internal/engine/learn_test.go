package engine

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/store"
)

var camp = []string{"/old/a.php", "/old/b.php", "/old/c.php", "/bk/site.zip"}

// history — три дня: сканеры сначала пробуют пути кампании, потом /.env
// (жёсткая причина и бан правилами); обычные гости ходят по страницам.
func history(t *testing.T, st *store.Store, start time.Time) {
	var rows []store.Row
	for d := 0; d < 3; d++ {
		day := start.Add(time.Duration(d) * 24 * time.Hour)
		for i := 0; i < 40; i++ {
			ip := fmt.Sprintf("198.18.%d.%d", d*40+i, 9)
			ts := day.Add(time.Duration(i) * time.Minute)
			for j, p := range append(append([]string{}, camp...), "/.env", "/.git/config", "/.env.bak") {
				rows = append(rows, store.Row{TS: ts.Add(time.Duration(j) * time.Second), IP: ip, Source: "web", Kind: "web_hit",
					Site: "a.example", Verb: "GET", Path: p, Status: 404, UA: "python-requests/2.31"})
			}
		}
		for i := 0; i < 200; i++ {
			ip := fmt.Sprintf("51.%d.%d.1", d, i)
			for _, p := range []string{"/", "/about"} {
				rows = append(rows, store.Row{TS: day.Add(2 * time.Hour), IP: ip, Source: "web", Kind: "web_hit",
					Site: "a.example", Verb: "GET", Path: p, Status: 200, UA: "Mozilla/5.0 Chrome/120.0"})
			}
		}
	}
	if err := st.Batch(rows, nil); err != nil {
		t.Fatal(err)
	}
}

func TestReplay(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
	history(t, st, start)
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Learn.MaxStep = 100
	r, err := Replay(cfg, st, start.Add(-time.Hour), start.Add(72*time.Hour), true)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	r.Print(&b)
	t.Log("\n" + b.String())
	// v0.9.1: советы по весам и замер последовательностей в отчёте повтора.
	for _, want := range []string{"Советы по весам правил", "Последовательности путей", "вывод:"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("в отчёте нет %q", want)
		}
	}
	if r.Weights.Bad == 0 {
		t.Fatalf("советы без исходов: %+v", r.Weights)
	}
	m := r.Metrics
	if r.Nights < 2 || m.Raised == 0 || m.Early == 0 || m.FalseSafe != 0 || m.Covered == 0 {
		t.Fatalf("повтор: ночей %d, %+v", r.Nights, m)
	}
	// Повтор ничего не пишет.
	if ls, _ := st.LearnLabels(start.Add(-48*time.Hour), false); len(ls) != 0 {
		t.Fatalf("повтор записал метки: %d", len(ls))
	}
}

// В движке опыт в тени: счёт и баны те же, что без него.
func TestLearnShadowDoesNotChangeScore(t *testing.T) {
	run := func(on bool) (int, int) {
		cfg := config.Default()
		cfg.DataDir = t.TempDir()
		cfg.Learn.Enabled = on
		cfg.Learn.MaxStep = 100
		e, err := New(cfg, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)
		for i := 0; i < 30; i++ {
			ip := netip.MustParseAddr(fmt.Sprintf("198.18.%d.9", i))
			for _, p := range append(append([]string{}, camp...), "/.env") {
				e.Handle(event.Event{Time: now, Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: p, Status: 404})
			}
		}
		e.Learn.Sleep(now.Add(20 * time.Hour))
		ip := netip.MustParseAddr("203.0.113.5")
		for _, p := range camp {
			e.Handle(event.Event{Time: now.Add(25 * time.Hour), Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: p, Status: 404})
		}
		s := e.IPSnapshot(ip)
		return s.Score, int(s.Learn.Extra)
	}
	offScore, _ := run(false)
	onScore, extra := run(true)
	if onScore != offScore {
		t.Fatalf("тень изменила счёт: %d против %d", onScore, offScore)
	}
	if extra < 10 {
		t.Fatalf("опыт не узнал кампанию: +%d", extra)
	}
}
