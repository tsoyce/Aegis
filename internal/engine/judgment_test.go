package engine

// v0.8 «Суждение» в движке.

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

// Перезапуск днём не стирает память дня: посетители и их пути вернутся из базы.
func TestWarmAfterRestart(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Learn.Enabled = true
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &fw{bans: map[netip.Addr]time.Duration{}}
	e1, err := New(cfg, st, f)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-2 * time.Hour)
	for i := 0; i < 12; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.18.%d.7", i))
		for j, p := range probes {
			e1.Handle(event.Event{Time: at.Add(time.Duration(i*10+j) * time.Second), Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: p, Status: 404})
		}
	}
	// Гость до прошлого сна в память дня не попадает: его уже учёл сон.
	e1.Handle(event.Event{Time: time.Now().Add(-5 * time.Hour), Source: event.SourceWeb, Kind: event.WebHit, IP: netip.MustParseAddr("198.19.0.2"), Path: "/y", Status: 404})
	e1.Flush()
	e1.Learn.Sleep(time.Now().Add(-3 * time.Hour))
	// Позавчерашний гость в память дня не попадает.
	e1.Handle(event.Event{Time: time.Now().Add(-50 * time.Hour), Source: event.SourceWeb, Kind: event.WebHit, IP: netip.MustParseAddr("198.19.0.1"), Path: "/x", Status: 404})
	e1.Flush()

	e2, err := New(cfg, st, f)
	if err != nil {
		t.Fatal(err)
	}
	if v := e2.Learn.Status(time.Now()).Visitors; v != 12 {
		t.Fatalf("после перезапуска посетителей %d, ждали 12", v)
	}
	if n := e2.Learn.PathsOf(netip.MustParseAddr("198.18.3.7")); n != len(probes) {
		t.Fatalf("путей у посетителя %d, ждали %d", n, len(probes))
	}
}

// Файлы браузеров не предлагаются и не принимаются, конфиги сканеров — да.
func TestBrowserFilesNotProposed(t *testing.T) {
	for _, p := range []string{"/manifest.json", "/asset-manifest.json", "/favicon.ico", "/.well-known/security.txt", "/apple-touch-icon-120x120.png", "/robots.txt"} {
		if r := ruleFor(p); r != "" {
			t.Errorf("ruleFor(%s) = %q, ждали пусто", p, r)
		}
	}
	if r := ruleFor("/env.js"); r != "=/env.js" {
		t.Errorf("ruleFor(/env.js) = %q", r)
	}
	e, _, _, _ := learnEngine(t, nil)
	if err := e.DecideRule("=/manifest.json", "accept", "t"); err == nil {
		t.Fatal("принят /manifest.json")
	}
	if err := e.DecideRule("=/manifest.json", "reject", "t"); err != nil {
		t.Fatalf("отклонить можно: %v", err)
	}
}

// Кампания «это сканеры»: её сети в бане, сеть со своим адресом — нет.
func TestBanCampaignNets(t *testing.T) {
	e, f, st, now := learnEngine(t, nil)
	_ = now
	cs := e.Learn.Campaigns()
	if len(cs) == 0 {
		t.Fatal("кампании нет")
	}
	c := cs[0]
	// Свой (снятый руками с бана) адрес в одной из сетей кампании.
	p0 := netip.MustParsePrefix(c.NetL[0])
	mine := p0.Addr().Next()
	e.Learn.Label(mine, false, 1, "unban", *now)
	res, err := e.BanCampaign(c.ID, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Banned) != len(c.NetL)-1 || len(res.Skipped) != 1 {
		t.Fatalf("забанено %d, пропущено %v из %d", len(res.Banned), res.Skipped, len(c.NetL))
	}
	for _, n := range res.Banned {
		if n == p0.String() {
			t.Fatal("забанена сеть со своим адресом")
		}
	}
	if len(f.nets) != len(res.Banned) {
		t.Fatalf("в фаерволе сетей %d", len(f.nets))
	}
	if bs, _ := st.Bans(*now, true, 100); len(bs) < len(res.Banned) {
		t.Fatalf("в журнале банов %d", len(bs))
	}
	if c2, _ := e.Learn.Campaign(c.ID); c2.Verdict != "bad" {
		t.Fatalf("вердикт %q", c2.Verdict)
	}
	if _, err := e.BanCampaign(999, "tester"); err == nil {
		t.Fatal("несуществующая кампания")
	}
}

// Недельный отчёт рассказывает об опыте: модель, кампании, предложения.
func TestWeeklyLearn(t *testing.T) {
	e, _, _, now := learnEngine(t, nil)
	txt := e.Weekly(*now)
	for _, want := range []string{"Опыт: модель 1", "Все детекторы только наблюдают", "Кампаний: 1", "Предложений правил"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("в отчёте нет %q:\n%s", want, txt)
		}
	}
	e.Learn.SetHold("проверка", *now)
	if !strings.Contains(e.Weekly(*now), "Снимок закреплён: проверка") {
		t.Fatal("нет закрепления в отчёте")
	}
}
