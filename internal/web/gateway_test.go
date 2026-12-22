package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/engine"
	"github.com/tsoyce/aegis/internal/store"
)

const gwSecret = "abcdefabcdefabcdefabcdefabcdef0123456789"

func newServer(t *testing.T, mod func(c *config.Config)) *Server {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Panel.Password = "secret"
	cfg.Allow.CIDRs = []string{"192.0.2.1/32"}
	mod(&cfg)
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

func peerServer(t *testing.T) *Server {
	return newServer(t, func(c *config.Config) {
		c.Bridge.Name, c.Bridge.URL, c.Bridge.Secret, c.Bridge.Gateway = "vpn", "https://main.example/v1/bridge", gwSecret, true
	})
}

func TestProxiedIdentity(t *testing.T) {
	s := peerServer(t)
	h := s.Panel()
	do := func(path, from, hdr, realIP string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = from + ":1234"
		if hdr != "" {
			r.Header.Set(proxyHeader, hdr)
		}
		if realIP != "" {
			r.Header.Set("X-Real-IP", realIP)
		}
		h.ServeHTTP(w, r)
		return w
	}
	now := time.Now()
	good := proxyHeaderValue(gwSecret, "vpn", "GET", "/health", "owner@tsoy", now)
	// С петли, подпись верна, человек снаружи (его адрес не в белом списке
	// второго сервера) — пускает: замок основной уже пропустил.
	if w := do("/health", "127.0.0.1", good, "198.51.100.200"); w.Code != 200 {
		t.Fatalf("через шлюз: %d %s", w.Code, w.Body)
	}
	cases := map[string][2]string{
		"не с петли":        {"203.0.113.1", good},
		"чужой путь":        {"127.0.0.1", proxyHeaderValue(gwSecret, "vpn", "GET", "/bans", "owner", now)},
		"чужой сервер":      {"127.0.0.1", proxyHeaderValue(gwSecret, "main", "GET", "/health", "owner", now)},
		"чужой секрет":      {"127.0.0.1", proxyHeaderValue("x"+gwSecret, "vpn", "GET", "/health", "owner", now)},
		"старая подпись":    {"127.0.0.1", proxyHeaderValue(gwSecret, "vpn", "GET", "/health", "owner", now.Add(-2*time.Minute))},
		"мусор в заголовке": {"127.0.0.1", "1.2.3"},
	}
	for name, c := range cases {
		w := do("/health", c[0], c[1], "198.51.100.200")
		if w.Code == 200 {
			t.Errorf("%s: пустил", name)
		}
	}
	// Без gateway = true заголовок не значит ничего.
	off := newServer(t, func(c *config.Config) {
		c.Bridge.Name, c.Bridge.URL, c.Bridge.Secret = "vpn", "https://main.example/v1/bridge", gwSecret
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/health", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set(proxyHeader, good)
	off.Panel().ServeHTTP(w, r)
	if w.Code == 200 {
		t.Fatal("без bridge.gateway пустил по заголовку")
	}
}

func TestGatewayFlow(t *testing.T) {
	peer := peerServer(t)
	tunnel := httptest.NewServer(peer.Panel()) // слушает 127.0.0.1 — как туннель
	defer tunnel.Close()
	tu, _ := url.Parse(tunnel.URL)

	main := newServer(t, func(c *config.Config) {
		c.Bridge.PanelURL, c.Bridge.NodeHost = "https://main.example", "aegis-%d.example"
		c.Bridge.Peers = []config.BridgePeer{{Name: "vpn", Secret: gwSecret, Number: 2, Tunnel: tu.Host}}
	})
	h := main.Panel()
	if u := main.NodeURL("vpn"); u != "https://aegis-2.example/" {
		t.Fatalf("адрес панели: %q", u)
	}
	get := func(host, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", path, nil)
		r.Host = host
		for _, c := range cookies {
			r.AddCookie(c)
		}
		h.ServeHTTP(w, r)
		return w
	}
	// 1. Без входа адрес второго сервера отправляет за билетом на основную.
	w := get("aegis-2.example", "/health")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://main.example/node/2/enter?back=%2Fhealth" {
		t.Fatalf("без входа: %d %s", w.Code, w.Header().Get("Location"))
	}
	// 2. Билет выдаётся только вошедшему в основную.
	if w := get("main.example", "/node/2/enter?back=/health"); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
		t.Fatalf("билет без входа: %d %s", w.Code, w.Header().Get("Location"))
	}
	mainCookie := w0(t, h)
	w = get("main.example", "/node/2/enter?back=/health", mainCookie)
	loc, _ := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusSeeOther || loc.Host != "aegis-2.example" || loc.Path != "/_aegis/enter" {
		t.Fatalf("билет: %d %s", w.Code, w.Header().Get("Location"))
	}
	// Чужой номер и испорченный билет не принимаются.
	if w := get("aegis-2.example", "/_aegis/enter?t="+url.QueryEscape(pass{User: "password"}.sealed(main, "t", 3, time.Now().Add(time.Minute).Unix()))); w.Code != 403 {
		t.Fatalf("билет другого сервера: %d", w.Code)
	}
	if w := get("aegis-2.example", "/_aegis/enter?t=1.2.3.4"); w.Code != 403 {
		t.Fatalf("мусорный билет: %d", w.Code)
	}
	// 3. Билет меняется на куку адреса второго сервера.
	w = get("aegis-2.example", loc.RequestURI())
	var node *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == nodeCookie {
			node = c
		}
	}
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/health" || node == nil || !node.Secure || !node.HttpOnly {
		t.Fatalf("вход по билету: %d %s %+v", w.Code, w.Header().Get("Location"), node)
	}
	// 4. Дальше — панель второго сервера, без её пароля и куки.
	w = get("aegis-2.example", "/health", node)
	if w.Code != 200 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("панель второго сервера: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "vpn") && !strings.Contains(w.Body.String(), "Здоровье") {
		t.Fatalf("это не панель второго сервера: %s", w.Body)
	}
	// Кука основной на адресе второго не работает, кука второго — на основной.
	if w := get("aegis-2.example", "/health", mainCookie); w.Code != http.StatusSeeOther {
		t.Fatalf("кука основной на втором: %d", w.Code)
	}
	if w := get("main.example", "/health", node); w.Code == 200 {
		t.Fatal("кука второго на основной")
	}
	// API и вход второго сервера через шлюз закрыты.
	for _, p := range []string{"/v1/check", "/sso/start"} {
		if w := get("aegis-2.example", p, node); w.Code != 404 {
			t.Errorf("%s через шлюз: %d", p, w.Code)
		}
	}
	// 5. Связи нет — понятная ошибка, а не пустая страница.
	tunnel.Close()
	if w := get("aegis-2.example", "/health", node); w.Code != http.StatusBadGateway {
		t.Fatalf("без туннеля: %d", w.Code)
	}
}

func TestSafeBack(t *testing.T) {
	for in, want := range map[string]string{"/feed?x=1": "/feed?x=1", "//evil.example": "/", "https://evil": "/", "/\\evil": "/", "": "/", "/_aegis/enter": "/"} {
		if got := safeBack(in); got != want {
			t.Errorf("%q → %q", in, got)
		}
	}
}
