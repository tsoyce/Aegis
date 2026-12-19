package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

const secret = "0123456789abcdef0123456789abcdef"

func body(t *testing.T, s Snapshot) []byte {
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func signed(t *testing.T, name string, at time.Time, s Snapshot) (string, string, []byte) {
	s.Name, s.At = name, at.UTC()
	b := body(t, s)
	ts := strconv.FormatInt(at.Unix(), 10)
	return ts, Sign(secret, name, at.Unix(), b), b
}

func TestAccept(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	dir := t.TempDir()
	r := NewReceiver(dir, []Peer{{"vpn", secret}})
	r.Now = func() time.Time { return now }

	ts, sig, b := signed(t, "vpn", now, Snapshot{Host: "vpn1", SSHFail24h: 7})
	if err := r.Accept("vpn", ts, sig, b, "198.51.100.2"); err != nil {
		t.Fatalf("верный снимок: %v", err)
	}
	if s, ok := r.Get("vpn"); !ok || s.Snap.SSHFail24h != 7 || s.From != "198.51.100.2" {
		t.Fatalf("снимок не запомнен: %+v", s)
	}
	// Повтор того же снимка.
	if err := r.Accept("vpn", ts, sig, b, ""); !errors.Is(err, ErrReplay) {
		t.Fatalf("повтор: %v", err)
	}
	// Слишком часто.
	ts2, sig2, b2 := signed(t, "vpn", now.Add(time.Second), Snapshot{})
	r.Now = func() time.Time { return now.Add(time.Second) }
	if err := r.Accept("vpn", ts2, sig2, b2, ""); !errors.Is(err, ErrReplay) {
		t.Fatalf("чаще MinGap: %v", err)
	}
	// Чужой секрет, чужое имя, подделка тела.
	if err := r.Accept("vpn", ts2, Sign("x"+secret, "vpn", now.Unix()+1, b2), b2, ""); !errors.Is(err, ErrUnknown) {
		t.Fatalf("чужой секрет: %v", err)
	}
	if err := r.Accept("main", ts2, sig2, b2, ""); !errors.Is(err, ErrUnknown) {
		t.Fatalf("неизвестный сервер: %v", err)
	}
	evil := []byte(strings.Replace(string(b2), `"ssh_fail_24h":0`, `"ssh_fail_24h":1`, 1))
	if err := r.Accept("vpn", ts2, sig2, evil, ""); !errors.Is(err, ErrUnknown) {
		t.Fatalf("подделка тела: %v", err)
	}
	// Подпись верна, но имя внутри снимка другое.
	in := Snapshot{Name: "other", At: now.Add(time.Minute).UTC()}
	bb := body(t, in)
	tsx := strconv.FormatInt(now.Add(time.Minute).Unix(), 10)
	r.Now = func() time.Time { return now.Add(time.Minute) }
	if err := r.Accept("vpn", tsx, Sign(secret, "vpn", now.Add(time.Minute).Unix(), bb), bb, ""); !errors.Is(err, ErrUnknown) {
		t.Fatalf("имя внутри снимка: %v", err)
	}
	// Часы разошлись.
	far := now.Add(time.Hour)
	ts3, sig3, b3 := signed(t, "vpn", far, Snapshot{})
	if err := r.Accept("vpn", ts3, sig3, b3, ""); !errors.Is(err, ErrTime) {
		t.Fatalf("время: %v", err)
	}
	// Большой снимок.
	if err := r.Accept("vpn", ts, sig, make([]byte, MaxBody+1), ""); !errors.Is(err, ErrSize) {
		t.Fatalf("размер: %v", err)
	}
	// Следующий снимок принимается и переживает перезапуск.
	next := now.Add(time.Minute)
	r.Now = func() time.Time { return next }
	ts4, sig4, b4 := signed(t, "vpn", next, Snapshot{SSHFail24h: 9})
	if err := r.Accept("vpn", ts4, sig4, b4, ""); err != nil {
		t.Fatalf("следующий: %v", err)
	}
	r2 := NewReceiver(dir, []Peer{{"vpn", secret}})
	if s, ok := r2.Get("vpn"); !ok || s.Snap.SSHFail24h != 9 {
		t.Fatalf("после перезапуска: %+v", s)
	}
	// Тот же снимок после перезапуска — всё ещё повтор.
	r2.Now = r.Now
	if err := r2.Accept("vpn", ts4, sig4, b4, ""); !errors.Is(err, ErrReplay) {
		t.Fatalf("повтор после перезапуска: %v", err)
	}
}

func TestTrim(t *testing.T) {
	s := Snapshot{Host: strings.Repeat("я", 500), SSHHourly: make([]int, 100)}
	for i := 0; i < 50; i++ {
		s.Bans = append(s.Bans, Ban{Reason: strings.Repeat("x", 1000)})
	}
	s.trim()
	if len([]rune(s.Host)) > 81 || len(s.SSHHourly) != 24 || len(s.Bans) != 10 || len(s.Bans[0].Reason) > 210 {
		t.Fatalf("не обрезано: host %d, hourly %d, bans %d", len(s.Host), len(s.SSHHourly), len(s.Bans))
	}
}

func TestWatch(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	r := NewReceiver("", []Peer{{"vpn", secret}, {"never", secret}})
	r.Now = func() time.Time { return now }
	ts, sig, b := signed(t, "vpn", now, Snapshot{})
	if err := r.Accept("vpn", ts, sig, b, ""); err != nil {
		t.Fatal(err)
	}
	var said []string
	say := func(m string) { said = append(said, m) }
	r.check(say)
	if len(said) != 0 {
		t.Fatalf("на связи, а сказано: %v", said)
	}
	r.Now = func() time.Time { return now.Add(Stale + time.Minute) }
	r.check(say)
	r.check(say)
	if len(said) != 1 || !strings.Contains(said[0], "vpn молчит") {
		t.Fatalf("пропажа — одно сообщение: %v", said)
	}
	later := now.Add(Stale + 2*time.Minute)
	r.Now = func() time.Time { return later }
	ts, sig, b = signed(t, "vpn", later, Snapshot{})
	if err := r.Accept("vpn", ts, sig, b, ""); err != nil {
		t.Fatal(err)
	}
	r.check(say)
	if len(said) != 2 || !strings.Contains(said[1], "снова на связи") {
		t.Fatalf("возврат: %v", said)
	}
	if l := r.List(); len(l) != 2 || l[0].Name != "never" || l[0].Seen != nil || !l[0].Stale || l[1].Stale {
		t.Fatalf("список: %+v", l)
	}
}

func TestSenderToReceiver(t *testing.T) {
	r := NewReceiver(t.TempDir(), []Peer{{"vpn", secret}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		if err := r.Accept(req.Header.Get("X-Aegis-Peer"), req.Header.Get("X-Aegis-Time"), req.Header.Get("X-Aegis-Signature"), b, ""); err != nil {
			http.Error(w, err.Error(), 401)
			return
		}
		w.WriteHeader(202)
	}))
	defer srv.Close()
	s := &Sender{URL: srv.URL, Name: "vpn", Secret: secret, Build: func() Snapshot { return Snapshot{Version: "t", SSHFail24h: 3} }}
	if err := s.Push(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, ok := r.Get("vpn"); !ok || got.Snap.SSHFail24h != 3 || got.Snap.Version != "t" {
		t.Fatalf("не дошло: %+v", got)
	}
	if ok, e := s.State(); ok.IsZero() || e != "" {
		t.Fatalf("состояние: %v %q", ok, e)
	}
	bad := &Sender{URL: srv.URL, Name: "vpn", Secret: "y" + secret[1:], Build: func() Snapshot { return Snapshot{} }}
	if err := bad.Push(context.Background()); err == nil {
		t.Fatal("чужой секрет принят")
	}
	if _, e := bad.State(); e == "" {
		t.Fatal("ошибка не запомнена")
	}
}
