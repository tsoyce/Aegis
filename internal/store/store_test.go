package store

import (
	"testing"
	"time"
)

func TestStore(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	h := now.Truncate(time.Hour)
	rows := []Row{
		{TS: now, IP: "192.0.2.1", Source: "ssh", Kind: "ssh_fail", User: "root", Score: 16},
		{TS: now, IP: "192.0.2.1", Source: "ssh", Kind: "ssh_fail", User: "root", Score: 32},
		{TS: now, IP: "192.0.2.2", Source: "web", Kind: "web_hit", Site: "example.com", Path: "/", Status: 200, Bot: "GPTBot", BotKind: "ai"},
	}
	roll := map[Rollup]int{{h, "ssh", "ssh_fail", ""}: 2, {h, "web", "web_hit", "ai"}: 1}
	if err := s.Batch(rows, roll); err != nil {
		t.Fatal(err)
	}
	if err := s.Batch(nil, map[Rollup]int{{h, "ssh", "ssh_fail", ""}: 3}); err != nil {
		t.Fatal(err)
	}
	if n, ips := s.Count("ssh", "ssh_fail", now.Add(-time.Hour)); n != 2 || ips != 1 {
		t.Fatalf("count %d %d", n, ips)
	}
	if n, b := s.CountBot("ai", now.Add(-time.Hour)); n != 1 || b != 1 {
		t.Fatalf("ai %d %d", n, b)
	}
	hr := s.Hourly("ssh", "ssh_fail", now, 24)
	if hr[23] != 5 {
		t.Fatalf("свёртка по часам: %v", hr)
	}
	got, ids, err := s.Recent(Filter{BotKind: "ai"})
	if err != nil || len(got) != 1 || got[0].Bot != "GPTBot" || len(ids) != 1 {
		t.Fatalf("лента: %v %+v", err, got)
	}
	if _, err := s.Top("ip; DROP TABLE events", "", now, 5); err == nil {
		t.Fatal("Top принял произвольное поле")
	}

	s.AddBan(Ban{IP: "192.0.2.1", At: now, Until: now.Add(time.Hour), Score: 96, Reason: "x", By: "auto"})
	if s.BanCount("192.0.2.1", now.Add(-time.Hour)) != 1 {
		t.Fatal("счёт банов")
	}
	if b, _ := s.Bans(now, true, 10); len(b) != 1 {
		t.Fatal("действующие баны")
	}
	s.LiftBan("192.0.2.1", now.Add(time.Second))
	if b, _ := s.Bans(now.Add(2*time.Second), true, 10); len(b) != 0 {
		t.Fatal("снятый бан остался действующим")
	}

	if !s.Login("root", "192.0.2.50", now) || s.Login("root", "192.0.2.50", now) {
		t.Fatal("новый вход определяется неверно")
	}

	s.SaveProfiles([]Profile{{IP: "192.0.2.1", FirstSeen: now, LastSeen: now, Hits: 2, MaxScore: 32}})
	s.SaveProfiles([]Profile{{IP: "192.0.2.1", FirstSeen: now, LastSeen: now, Hits: 3, MaxScore: 10}})
	if p, ok := s.Profile("192.0.2.1"); !ok || p.Hits != 5 || p.MaxScore != 32 {
		t.Fatalf("профиль: %+v", p)
	}
	if err := s.Retain(now.Add(30*24*time.Hour), 14*24*time.Hour, 90*24*time.Hour, 365*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Count("ssh", "", time.Time{}); n != 0 {
		t.Fatal("старые события не удалены")
	}
}
