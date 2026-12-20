package bridge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestCleanIntel(t *testing.T) {
	now := time.Now()
	in := []Intel{
		{IP: "203.0.113.1", Source: "rule:ssh_root", At: now},
		{IP: "10.0.0.1", Source: "rule:scan", At: now},                        // частная сеть
		{IP: "203.0.113.2", Source: "rule:whatever", At: now},                 // неизвестный источник
		{IP: "203.0.113.3", Source: "rule:scan", At: now.Add(-7 * time.Hour)}, // старая
		{IP: "x", Source: "manual", At: now},
		{IP: "::ffff:203.0.113.4", Source: "manual", At: now, Server: "../etc"},
	}
	out := CleanIntel(in, now)
	if len(out) != 2 || out[1].IP != "203.0.113.4" || out[1].Server != "" {
		t.Fatalf("%+v", out)
	}
}

func TestRelay(t *testing.T) {
	r := NewRelay()
	now := time.Now()
	r.Add("main", []Intel{{IP: "203.0.113.1", Source: "manual", At: now}})
	r.Add("vpn", []Intel{{IP: "203.0.113.2", Source: "rule:ssh_root", At: now}})
	got := r.For("vpn", now)
	if len(got) != 1 || got[0].IP != "203.0.113.1" || got[0].Server != "main" {
		t.Fatalf("vpn получил: %+v", got)
	}
	if again := r.For("vpn", now); len(again) != 0 {
		t.Fatalf("повтор: %+v", again)
	}
	if web := r.For("web", now); len(web) != 2 {
		t.Fatalf("третий сервер: %+v", web)
	}
}

// Отправитель принимает улики только с верной подписью к своему снимку.
func TestSenderIntel(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"
	var sign = func(peer string, ts int64, xs []Intel) string { return SignIntel(secret, peer, ts, xs) }
	bad := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts, _ := strconv.ParseInt(r.Header.Get("X-Aegis-Time"), 10, 64)
		xs := []Intel{{IP: "203.0.113.9", Source: "rule:scan", At: time.Now(), Server: "main"}}
		sig := sign("vpn", ts, xs)
		if bad {
			sig = sign("vpn", ts-1, xs) // подпись к другому снимку
		}
		json.NewEncoder(w).Encode(map[string]any{"intel": xs, "intel_sig": sig})
	}))
	defer srv.Close()
	var got []Intel
	var back []Intel
	s := &Sender{URL: srv.URL, Name: "vpn", Secret: secret, Build: func() Snapshot { return Snapshot{} },
		TakeIntel: func() []Intel { return []Intel{{IP: "203.0.113.1", Source: "manual", At: time.Now()}} },
		IntelBack: func(xs []Intel) { back = xs },
		OnIntel:   func(xs []Intel) { got = append(got, xs...) }}
	if err := s.Push(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || s.IntelIn() != 1 {
		t.Fatalf("улики не приняты: %+v", got)
	}
	bad = true
	time.Sleep(1100 * time.Millisecond)
	if err := s.Push(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("приняты с чужой подписью: %+v", got)
	}
	srv.Close()
	s.Push(t.Context())
	if len(back) != 1 {
		t.Fatalf("недошедшие улики не вернулись: %+v", back)
	}
}
