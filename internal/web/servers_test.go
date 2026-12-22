package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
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

func TestServerCommands(t *testing.T) {
	s := setupBridge(t)
	h := s.Panel()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, pushReq(t, bridge.Snapshot{Mode: "observe", Control: []string{"mode", "ban", "unban", "allow"}}, peerSecret, "203.0.113.50"))
	if w.Code != 202 {
		t.Fatalf("снимок: %d", w.Code)
	}
	c := w0(t, h)
	csrf := s.sign("c|" + c.Value)[:32]
	post := func(path, body, from string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", path, strings.NewReader(body+"&csrf="+csrf))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if from != "" {
			r.RemoteAddr = from + ":5555"
		}
		r.AddCookie(c)
		h.ServeHTTP(w, r)
		return w
	}
	loc := func(w *httptest.ResponseRecorder) string {
		l, _ := url.QueryUnescape(w.Header().Get("Location"))
		return l
	}

	// Без CSRF — отказ.
	w = httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/servers/vpn/cmd", strings.NewReader("do=ban&arg=203.0.113.9"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(c)
	h.ServeHTTP(w, r)
	if w.Code == http.StatusSeeOther && strings.Contains(loc(w), "отправлена") {
		t.Fatal("команда без CSRF")
	}
	// Защиту без галочки и сеть шире /24 не отправляем.
	if l := loc(post("/servers/vpn/cmd", "do=enforce", "")); !strings.Contains(l, "подтверждение") {
		t.Fatalf("enforce без галочки: %s", l)
	}
	if l := loc(post("/servers/vpn/cmd", "do=ban&arg=10.0.0.0/8", "")); !strings.Contains(l, "шире") {
		t.Fatalf("бан /8: %s", l)
	}
	if l := loc(post("/servers/vpn/cmd", "do=allow&arg=0.0.0.0/0", "")); !strings.Contains(l, "шире") {
		t.Fatalf("белый список 0/0: %s", l)
	}
	// Своими кнопками нельзя слать команды «этому серверу» через мост.
	if w := post("/servers/main/cmd", "do=ban&arg=203.0.113.9", ""); w.Code != 404 {
		t.Fatalf("команда себе: %d", w.Code)
	}
	for _, body := range []string{"do=ban&arg=203.0.113.9&ttl=2h", "do=enforce&confirm=on", "do=unban&arg=203.0.113.9"} {
		if l := loc(post("/servers/vpn/cmd", body, "")); !strings.Contains(l, "отправлена") {
			t.Fatalf("%s: %s", body, l)
		}
	}
	// Включить защиту с недоверенного места нельзя: замок панели не пускает
	// туда вовсе, а если пустил (открыт на время) — отказ в обработчике.
	if w := post("/servers/vpn/cmd", "do=enforce&confirm=on", "198.51.100.200"); w.Code != 403 && !strings.Contains(loc(w), "доверенного") {
		t.Fatalf("enforce снаружи: %d %s", w.Code, loc(w))
	}
	p := s.Bridge.Pending("vpn")
	if len(p) != 3 || p[0].Kind != "ban" || p[0].TTL != "2h" || p[1].Kind != "mode" || p[1].Arg != "enforce" || p[1].From != "192.0.2.1" {
		t.Fatalf("очередь: %+v", p)
	}
	// Название.
	if l := loc(post("/servers/vpn/label", "label=VPN+Германия", "")); !strings.Contains(l, "сохранено") {
		t.Fatalf("название: %s", l)
	}
	w = httptest.NewRecorder()
	r = httptest.NewRequest("GET", "/servers/vpn", nil)
	r.AddCookie(c)
	h.ServeHTTP(w, r)
	if body := w.Body.String(); w.Code != 200 || !strings.Contains(body, "VPN Германия") || !strings.Contains(body, "Журнал команд") || !strings.Contains(body, "отправлено, ждёт сервер") {
		t.Fatalf("страница сервера: %d", w.Code)
	}
	w = httptest.NewRecorder()
	r = httptest.NewRequest("GET", "/", nil)
	r.AddCookie(c)
	h.ServeHTTP(w, r)
	if body := w.Body.String(); w.Code != 200 || !strings.Contains(body, `href="/servers/vpn"`) || !strings.Contains(body, "VPN Германия") {
		t.Fatalf("обзор без карточки второго сервера: %d", w.Code)
	}
}

func TestExecCommand(t *testing.T) {
	s, e := setup(t)
	e.Banner.FW = nopFW{}
	cmd := func(kind, arg, ttl, from string) (string, error) {
		return s.execCommand(bridge.Command{Kind: kind, Arg: arg, TTL: ttl, From: from, By: "owner"})
	}
	// Защиту не включаем, если нажавший не в белом списке этого сервера.
	if _, err := cmd("mode", "enforce", "", "203.0.113.200"); err == nil || e.Enforcing() {
		t.Fatal("защита включена для чужого адреса")
	}
	if _, err := cmd("mode", "enforce", "", "198.51.100.7"); err != nil || !e.Enforcing() {
		t.Fatalf("защита: %v", err)
	}
	if _, err := cmd("ban", "203.0.113.9", "2h", ""); err != nil {
		t.Fatalf("бан: %v", err)
	}
	if _, err := cmd("ban", "198.51.100.7", "", ""); err == nil {
		t.Fatal("забанен адрес из белого списка")
	}
	if _, err := cmd("ban", "10.0.0.0/8", "", ""); err == nil {
		t.Fatal("забанена сеть /8")
	}
	if _, err := cmd("unban", "203.0.113.9", "", ""); err != nil {
		t.Fatalf("снять: %v", err)
	}
	if _, err := cmd("allow", "0.0.0.0/0", "", ""); err == nil {
		t.Fatal("весь мир в белом списке")
	}
	if _, err := cmd("allow", "203.0.113.0/24", "", ""); err != nil {
		t.Fatalf("белый список: %v", err)
	}
	if _, err := cmd("mode", "observe", "", ""); err != nil || e.Enforcing() {
		t.Fatalf("наблюдение: %v", err)
	}
	if _, err := cmd("shell", "id", "", ""); err == nil {
		t.Fatal("неизвестная команда выполнена")
	}
}

func TestSharedSettings(t *testing.T) {
	main := setupBridge(t)
	main.E.Cfg.Allow.CIDRs = append(main.E.Cfg.Allow.CIDRs, "203.0.113.0/24")
	h := main.Panel()
	// Сервер не принимает настройки — их нет в ответе.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, pushReq(t, bridge.Snapshot{}, peerSecret, "203.0.113.50"))
	if strings.Contains(w.Body.String(), `"settings"`) {
		t.Fatal("настройки ушли серверу без follow")
	}
	seenAt(main, -time.Minute)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, pushReq(t, bridge.Snapshot{Follow: true}, peerSecret, "203.0.113.50"))
	var reply struct {
		Settings *bridge.Settings `json:"settings"`
	}
	json.Unmarshal(w.Body.Bytes(), &reply)
	if reply.Settings == nil || reply.Settings.Verify(peerSecret, "vpn") != nil {
		t.Fatalf("настройки в ответе: %s", w.Body)
	}
	// Второй сервер применяет.
	peer, e := setup(t)
	if err := peer.applyShared(*reply.Settings); err != nil {
		t.Fatal(err)
	}
	if ok, why := e.Allow.Allowed(netip.MustParseAddr("203.0.113.9")); !ok || why != engine.SharedNote {
		t.Fatalf("общий белый список: %v %q", ok, why)
	}
	// Та же версия у сервера — не шлём снова.
	seenAt(main, -time.Minute)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, pushReq(t, bridge.Snapshot{Follow: true, SettingsVersion: reply.Settings.Version}, peerSecret, "203.0.113.50"))
	if strings.Contains(w.Body.String(), `"settings"`) {
		t.Fatal("одинаковая версия отправлена снова")
	}
	// Основная убрала сеть — у второго она тоже уходит, свои записи остаются.
	reply.Settings.Allow = []string{"192.0.2.1/32"}
	peer.applyShared(*reply.Settings)
	if ok, _ := e.Allow.Allowed(netip.MustParseAddr("203.0.113.9")); ok {
		t.Fatal("убранная сеть осталась")
	}
	if ok, _ := e.Allow.Allowed(netip.MustParseAddr("198.51.100.7")); !ok {
		t.Fatal("свой белый список второго сервера пропал")
	}
}

// seenAt сдвигает последний снимок vpn назад: снимки чаще MinGap не принимаются.
func seenAt(s *Server, d time.Duration) {
	s.Bridge.Shift("vpn", d)
}
