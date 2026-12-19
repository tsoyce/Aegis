package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/bridge"
	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/engine"
	"github.com/tsoyce/aegis/internal/store"
)

const peerSecret = "fedcba9876543210fedcba9876543210"

func setupBridge(t *testing.T) *Server {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Panel.Password = "secret"
	cfg.Allow.CIDRs = []string{"192.0.2.1/32"}
	cfg.Bridge.Peers = []config.BridgePeer{{Name: "vpn", Secret: peerSecret}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e, err := engine.New(cfg, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(e)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pushReq(t *testing.T, snap bridge.Snapshot, secret, from string) *http.Request {
	snap.Name, snap.At = "vpn", time.Now().UTC().Truncate(time.Second)
	b, _ := json.Marshal(snap)
	r := httptest.NewRequest("POST", "/v1/bridge", bytes.NewReader(b))
	r.RemoteAddr = from + ":4444"
	r.Header.Set("X-Aegis-Peer", "vpn")
	r.Header.Set("X-Aegis-Time", strconv.FormatInt(snap.At.Unix(), 10))
	r.Header.Set("X-Aegis-Signature", bridge.Sign(secret, "vpn", snap.At.Unix(), b))
	return r
}

func TestBridgeEndToEnd(t *testing.T) {
	s := setupBridge(t)
	h := s.Panel()
	// Снимок приходит с недоверенного адреса: замок панели его не держит,
	// держит подпись.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, pushReq(t, bridge.Snapshot{Host: "<script>x</script>", SSHFail24h: 34355, Mode: "observe",
		Fail2ban: &bridge.Fail2ban{Running: true, Jails: []bridge.Jail{{Name: "sshd", Banned: 1}}}}, peerSecret, "203.0.113.50"))
	if w.Code != 202 {
		t.Fatalf("снимок: %d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, pushReq(t, bridge.Snapshot{}, "x"+peerSecret[1:], "203.0.113.50"))
	if w.Code != 401 {
		t.Fatalf("чужая подпись: %d", w.Code)
	}
	// Экран без входа закрыт.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/servers", nil))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("/servers без входа: %d", w.Code)
	}
	cookie := w0(t, h)
	for _, p := range []string{"/servers", "/servers/vpn", "/servers/main", "/health"} {
		w = httptest.NewRecorder()
		r := httptest.NewRequest("GET", p, nil)
		r.AddCookie(cookie)
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
		body := w.Body.String()
		if strings.Contains(body, "<script>x") {
			t.Fatalf("%s: данные снимка не экранированы", p)
		}
		if p == "/servers" && (!strings.Contains(body, num(34355)) || !strings.Contains(body, "на связи")) {
			t.Fatalf("/servers без снимка vpn: %s", body)
		}
	}
	w = httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/servers/nope", nil)
	r.AddCookie(cookie)
	h.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("неизвестный сервер: %d", w.Code)
	}
}

func TestBridgeOffByDefault(t *testing.T) {
	s, _ := setup(t)
	w := httptest.NewRecorder()
	s.Panel().ServeHTTP(w, pushReq(t, bridge.Snapshot{}, peerSecret, "203.0.113.50"))
	if w.Code != 404 {
		t.Fatalf("мост без настроек: %d", w.Code)
	}
}
