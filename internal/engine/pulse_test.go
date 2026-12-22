package engine

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/config"
)

func tgServer(t *testing.T) *[]string {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		got = append(got, r.Form.Get("text"))
	}))
	t.Cleanup(srv.Close)
	alertAPI = srv.URL
	t.Cleanup(func() { alertAPI = "" })
	return &got
}

func TestAlertAfterCrash(t *testing.T) {
	got := tgServer(t)
	c := config.Default()
	c.DataDir = t.TempDir()
	if err := Alert(c, "signal", t0); err == nil {
		t.Fatal("без Telegram сообщить некому — это ошибка в журнал")
	}
	c.Telegram.Token, c.Telegram.ChatID = "1:x", "2"
	for _, r := range []string{"success", ""} {
		if err := Alert(c, r, t0); err != nil || len(*got) != 0 {
			t.Fatalf("штатная остановка: %v %v", err, *got)
		}
	}
	for i := 0; i < 5; i++ { // падает по кругу
		if err := Alert(c, "watchdog", t0.Add(time.Duration(i)*5*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if len(*got) != 1 || !strings.Contains((*got)[0], "завис") {
		t.Fatalf("%v", *got)
	}
	if Alert(c, "oom-kill", t0.Add(2*time.Hour)); len(*got) != 2 {
		t.Fatal("через два часа снова молчит")
	}
}

func TestPulse(t *testing.T) {
	e, _, _ := newEngine(t, "observe")
	dir := e.Cfg.DataDir
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e.pulseStart(ctx)
	if p, ok := readPulse(dir); !ok || p.Clean || !p.Alive.Equal(t0) {
		t.Fatalf("%+v", p)
	}
	e.Now = func() time.Time { return t0.Add(time.Minute) }
	e.pulseBeat()
	if p, _ := readPulse(dir); !p.Alive.Equal(t0.Add(time.Minute)) {
		t.Fatalf("%+v", p)
	}
	e.pulseStop()
	p, _ := readPulse(dir)
	if !p.Clean {
		t.Fatal("штатная остановка не отмечена")
	}
	e.pulseBack(p)
	if p, _ := readPulse(dir); !p.Back.IsZero() {
		t.Fatal("Telegram не настроен, а сообщение отмечено отправленным")
	}
	e.Notify.Token, e.Notify.ChatID, e.Notify.API = "1:x", "2", "http://127.0.0.1:1"
	e.pulseBack(p)
	if p, _ := readPulse(dir); p.Back.IsZero() {
		t.Fatal("сообщение о возвращении не отмечено: повторится при каждом сбое")
	}
}

func TestWatchdogKick(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "n")
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	t.Setenv("NOTIFY_SOCKET", sock)
	if w := newWatchdog(); w.addr != "" {
		t.Fatal("знак жизни, которого systemd не ждёт")
	}
	t.Setenv("WATCHDOG_USEC", "180000000")
	w := newWatchdog()
	w.kick(t0)
	w.kick(t0.Add(time.Second)) // не чаще раза в 10 с
	b := make([]byte, 64)
	c.SetReadDeadline(time.Now().Add(time.Second))
	if n, _ := c.Read(b); string(b[:n]) != "WATCHDOG=1" {
		t.Fatalf("%q", b[:n])
	}
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := c.Read(b); err == nil {
		t.Fatal("слишком часто")
	}
}

// v0.9: срок бана — от нарушения, а не от чтения лога.
func TestOldLogBan(t *testing.T) {
	e, f, st := newEngine(t, "enforce")
	old, fresh := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2")
	brute(e, old.String(), 6, t0.Add(-10*24*time.Hour))
	if _, ok := f.bans[old]; ok {
		t.Fatal("запись десятидневной давности дала свежий бан")
	}
	if bs, _ := st.IPBans(old.String()); len(bs) != 1 || bs[0].Applied || bs[0].Until.After(t0) {
		t.Fatalf("история: %+v", bs)
	}
	brute(e, fresh.String(), 6, t0.Add(-4*time.Minute-5*time.Second))
	if d := f.bans[fresh]; d != 6*time.Minute {
		t.Fatalf("осталось %v, ждали 6 минут", d)
	}
	e.mu.Lock()
	u := e.banned[fresh]
	e.mu.Unlock()
	if !u.Equal(t0.Add(6 * time.Minute)) {
		t.Fatalf("до %v", u)
	}
}
