package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// pair — основная панель (приёмник за httptest) и второй сервер (отправитель).
func pair(t *testing.T, control map[string]bool, exec Executor) (*Receiver, *Sender) {
	r := NewReceiver(t.TempDir(), []Peer{{"vpn", secret}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		name := req.Header.Get("X-Aegis-Peer")
		if err := r.Accept(name, req.Header.Get("X-Aegis-Time"), req.Header.Get("X-Aegis-Signature"), b, ""); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		w.WriteHeader(202)
		writeJSON(w, map[string]any{"ok": true, "commands": r.Pending(name)})
	}))
	t.Cleanup(srv.Close)
	s := &Sender{URL: srv.URL, Name: "vpn", Secret: secret, Control: control, Exec: exec,
		DonePath: filepath.Join(t.TempDir(), "done.json"), Build: func() Snapshot { return Snapshot{} }}
	return r, s
}

func push(t *testing.T, s *Sender) {
	t.Helper()
	if err := s.Push(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCommandRoundTrip(t *testing.T) {
	var ran []Command
	exec := func(c Command) (string, error) {
		ran = append(ran, c)
		if c.Arg == "203.0.113.66" {
			return "", errors.New("в белом списке")
		}
		return "готово", nil
	}
	r, s := pair(t, map[string]bool{"ban": true, "mode": true}, exec)

	// Пока сервер не прислал снимок, неизвестно, что он принимает.
	if _, err := r.Enqueue("vpn", "ban", "203.0.113.5", "1h", "192.0.2.1", "owner"); !errors.Is(err, ErrNoControl) {
		t.Fatalf("до снимка: %v", err)
	}
	push(t, s)
	if _, err := r.Enqueue("vpn", "allow", "203.0.113.5", "", "192.0.2.1", "owner"); !errors.Is(err, ErrNoControl) {
		t.Fatalf("allow не принимается сервером: %v", err)
	}
	if _, err := r.Enqueue("vpn", "rm -rf", "/", "", "", ""); err == nil {
		t.Fatal("неизвестная команда принята")
	}
	a, err := r.Enqueue("vpn", "ban", "203.0.113.5", "1h", "192.0.2.1", "owner")
	if err != nil {
		t.Fatal(err)
	}
	r.Enqueue("vpn", "ban", "203.0.113.66", "", "192.0.2.1", "owner")

	r.seenAt("vpn", -time.Minute)
	push(t, s) // забирает и выполняет
	if len(ran) != 2 || ran[0].ID != a.ID || ran[0].TTL != "1h" {
		t.Fatalf("выполнено: %+v", ran)
	}
	if p := r.Pending("vpn"); len(p) != 2 {
		t.Fatalf("до итога команды ещё ждут: %d", len(p))
	}
	r.seenAt("vpn", -time.Minute)
	push(t, s) // приносит итоги
	h := r.History("vpn")
	if len(h) != 2 || h[1].ID != a.ID || h[1].Status != "ok" || h[0].Status != "fail" || h[0].Msg != "в белом списке" {
		t.Fatalf("журнал: %+v", h)
	}
	if len(r.Pending("vpn")) != 0 {
		t.Fatal("выполненные команды снова в очереди")
	}
	// Повтор той же команды (например, ответ записан и проигран) не выполняется.
	if s.handle([]Command{a.Command}) || len(ran) != 2 {
		t.Fatal("повтор выполнен")
	}
	// И после перезапуска агента.
	s2 := &Sender{Name: "vpn", Secret: secret, Control: s.Control, Exec: exec, DonePath: s.DonePath}
	if s2.handle([]Command{a.Command}) || len(ran) != 2 {
		t.Fatal("повтор после перезапуска выполнен")
	}
}

func TestCommandRejected(t *testing.T) {
	ran := 0
	exec := func(c Command) (string, error) { ran++; return "ok", nil }
	s := &Sender{Name: "vpn", Secret: secret, Control: map[string]bool{"ban": true}, Exec: exec, DonePath: filepath.Join(t.TempDir(), "d.json")}
	mk := func(kind string, issued time.Time) Command {
		c := Command{ID: newID(), Kind: kind, Arg: "203.0.113.5", Issued: issued.UTC().Truncate(time.Second)}
		c.Sig = SignCommand(secret, "vpn", c)
		return c
	}
	// Подделанная подпись: без итога и без выполнения.
	bad := mk("ban", time.Now())
	bad.Arg = "198.51.100.1"
	s.handle([]Command{bad})
	// Подпись для другого сервера.
	other := Command{ID: newID(), Kind: "ban", Arg: "203.0.113.5", Issued: time.Now().UTC().Truncate(time.Second)}
	other.Sig = SignCommand(secret, "main", other)
	s.handle([]Command{other})
	if ran != 0 || len(s.takeAcks()) != 0 {
		t.Fatalf("чужие команды: выполнено %d", ran)
	}
	// Просроченная и не разрешённая сервером — итог с отказом, без выполнения.
	s.handle([]Command{mk("ban", time.Now().Add(-CmdTTL-time.Minute)), mk("mode", time.Now())})
	acks := s.takeAcks()
	if ran != 0 || len(acks) != 2 || acks[0].OK || acks[1].OK {
		t.Fatalf("отказы: выполнено %d, итоги %+v", ran, acks)
	}
	s.handle([]Command{mk("ban", time.Now())})
	if ran != 1 {
		t.Fatal("верная команда не выполнена")
	}
}

func TestCommandExpiresAndLabels(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	dir := t.TempDir()
	r := NewReceiver(dir, []Peer{{"vpn", secret}})
	r.Now = func() time.Time { return now }
	r.seen["vpn"] = Seen{Snap: Snapshot{Name: "vpn", Control: []string{"unban"}}, Received: now}
	if _, err := r.Enqueue("vpn", "unban", "203.0.113.5", "", "", "owner"); err != nil {
		t.Fatal(err)
	}
	r.Now = func() time.Time { return now.Add(CmdTTL + time.Second) }
	if len(r.Pending("vpn")) != 0 || r.History("vpn")[0].Status != "expired" {
		t.Fatal("просроченная команда всё ещё ждёт")
	}
	for i := 0; i < maxPending; i++ {
		r.Enqueue("vpn", "unban", "203.0.113.5", "", "", "")
	}
	if _, err := r.Enqueue("vpn", "unban", "203.0.113.5", "", "", ""); !errors.Is(err, ErrQueue) {
		t.Fatalf("переполнение очереди: %v", err)
	}
	if err := r.SetLabel("vpn", "VPN Германия"); err != nil {
		t.Fatal(err)
	}
	r2 := NewReceiver(dir, []Peer{{"vpn", secret}})
	if r2.Labels()["vpn"] != "VPN Германия" || len(r2.History("vpn")) != maxPending+1 {
		t.Fatalf("после перезапуска: %v, журнал %d", r2.Labels(), len(r2.History("vpn")))
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	b, _ := json.Marshal(v)
	w.Write(b)
}

// seenAt сдвигает время последнего снимка: в тестах снимки идут подряд,
// а приёмник берёт их не чаще MinGap.
func (r *Receiver) seenAt(name string, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.seen[name]
	s.Snap.At = s.Snap.At.Add(d)
	r.seen[name] = s
}
