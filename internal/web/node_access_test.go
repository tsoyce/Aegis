package web

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/ban"
	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/store"
)

func gwMain(t *testing.T, tunnel string) *Server {
	return newServer(t, func(c *config.Config) {
		c.Bridge.PanelURL, c.Bridge.NodeHost = "https://main.example", "aegis-%d.example"
		c.Bridge.Peers = []config.BridgePeer{{Name: "vpn", Secret: gwSecret, Number: 2, Tunnel: tunnel}}
	})
}

type visitor struct {
	h  http.Handler
	ip string
	ck map[string][]*http.Cookie // свои у каждого адреса сайта, как в браузере
}

func (v *visitor) do(method, host, path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(form.Encode()))
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.RemoteAddr = v.ip + ":1"
	for _, c := range v.ck[host] {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	v.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		v.ck[host] = append([]*http.Cookie{c}, v.ck[host]...)
	}
	return w
}

// v0.8.4: телефон, запомненный основной панелью, открывает и панель второго
// сервера из любой сети; чужой — по-прежнему нет; забытое устройство — нет.
func TestNodeFromRememberedDevice(t *testing.T) {
	peer := peerServer(t)
	tunnel := httptest.NewServer(peer.Panel())
	defer tunnel.Close()
	tu, _ := url.Parse(tunnel.URL)
	main := gwMain(t, tu.Host)
	h := main.Panel()
	key := strings.Repeat("k", 64)
	main.S.AddTrust(store.Trust{Kind: "device", Value: devHash(key), Who: "u", At: time.Now()})
	phone := &visitor{h: h, ip: "203.0.113.50", ck: map[string][]*http.Cookie{"main.example": {{Name: devCookie, Value: key}}}}
	if w := phone.do("POST", "main.example", "/login", url.Values{"password": {"secret"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("вход с телефона: %d", w.Code)
	}
	w := phone.do("GET", "aegis-2.example", "/health", nil)
	if w.Header().Get("Location") != "https://main.example/node/2/enter?back=%2Fhealth" {
		t.Fatalf("за билетом: %d %q", w.Code, w.Header().Get("Location"))
	}
	w = phone.do("GET", "main.example", "/node/2/enter?back=%2Fhealth", nil)
	loc, _ := url.Parse(w.Header().Get("Location"))
	w = phone.do("GET", "aegis-2.example", loc.RequestURI(), nil)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("вход по билету: %d", w.Code)
	}
	if w := phone.do("GET", "aegis-2.example", "/health", nil); w.Code != 200 {
		t.Fatalf("панель второго сервера с телефона: %d", w.Code)
	}
	// Чужой: основная отвечает 403, билет без устройства не открывает ничего.
	alien := &visitor{h: h, ip: "203.0.113.66", ck: map[string][]*http.Cookie{}}
	if w := alien.do("GET", "main.example", "/node/2/enter", nil); w.Code != 403 {
		t.Fatalf("чужой на основной: %d", w.Code)
	}
	plain := pass{User: "u"}.sealed(main, "t", 2, time.Now().Add(ticketTTL).Unix())
	if w := alien.do("GET", "aegis-2.example", "/_aegis/enter?t="+url.QueryEscape(plain), nil); w.Code != 403 {
		t.Fatalf("билет без устройства: %d", w.Code)
	}
	if w := alien.do("POST", "aegis-2.example", "/health", url.Values{}); w.Code != 403 {
		t.Fatalf("чужой POST: %d", w.Code)
	}
	// Устройство забыли — вход в оба сервера закрыт.
	trs, _ := main.S.Trusts()
	main.S.DelTrust(trs[0].ID)
	if w := phone.do("GET", "aegis-2.example", "/health", nil); w.Code == 200 {
		t.Fatal("забытое устройство всё ещё открывает второй сервер")
	}
}

// v0.8.4: после выхода и нового входа билет действует сразу, а не через 12
// часов; выход же гасит вход во вторые серверы.
func TestLogoutAndNodes(t *testing.T) {
	peer := peerServer(t)
	tunnel := httptest.NewServer(peer.Panel())
	defer tunnel.Close()
	tu, _ := url.Parse(tunnel.URL)
	main := gwMain(t, tu.Host)
	u := "password"
	main.revoke(u)
	main.revoked[u] = time.Now().Add(-time.Hour)
	tk := pass{User: u}.sealed(main, "t", 2, time.Now().Add(ticketTTL).Unix())
	if _, ok := main.readPass("t", tk, 2, ticketTTL); !ok {
		t.Fatal("выход час назад закрыл новый билет")
	}
	old := pass{User: u}.sealed(main, "n", 2, time.Now().Add(nodeSession-2*time.Hour).Unix())
	if _, ok := main.readPass("n", old, 2, nodeSession); ok {
		t.Fatal("вход до выхода пережил выход")
	}
	b := &visitor{h: main.Panel(), ip: "192.0.2.1", ck: map[string][]*http.Cookie{}}
	b.do("POST", "main.example", "/login", url.Values{"password": {"secret"}})
	loc, _ := url.Parse(b.do("GET", "main.example", "/node/2/enter", nil).Header().Get("Location"))
	b.do("GET", "aegis-2.example", loc.RequestURI(), nil)
	if w := b.do("GET", "aegis-2.example", "/health", nil); w.Code != 200 {
		t.Fatalf("до выхода: %d", w.Code)
	}
	saved := append([]*http.Cookie(nil), b.ck["main.example"]...)
	b.do("POST", "main.example", "/logout", url.Values{})
	b.ck["main.example"] = saved // украденная копия куки
	if w := b.do("GET", "main.example", "/health", nil); w.Code == 200 {
		t.Fatal("после «Выйти» старая кука действует")
	}
	if w := b.do("GET", "aegis-2.example", "/health", nil); w.Code == 200 {
		t.Fatal("после «Выйти» второй сервер открыт")
	}
	// Перезапуск ничего не забывает.
	again, err := New(main.E)
	if err != nil {
		t.Fatal(err)
	}
	b.h = again.Panel()
	if w := b.do("GET", "main.example", "/health", nil); w.Code == 200 {
		t.Fatal("после перезапуска погашенный вход ожил")
	}
}

func TestAllowScreenRemove(t *testing.T) {
	s, e := setup(t)
	h := s.Panel()
	b := &visitor{h: h, ip: "192.0.2.1", ck: map[string][]*http.Cookie{"p": {w0(t, h)}}}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(b.ck["p"][0])
	csrf := s.csrfToken(r)
	post := func(kv ...string) string {
		f := url.Values{"csrf": {csrf}}
		for i := 0; i < len(kv); i += 2 {
			f.Set(kv[i], kv[i+1])
		}
		w := b.do("POST", "p", "/allow", f)
		m, _ := url.Parse(w.Header().Get("Location"))
		return m.Query().Get("m") + m.Query().Get("e") // ошибки с v0.8.4 идут в e
	}
	if m := post("cidr", "0.0.0.0/0"); !strings.Contains(m, "не шире") {
		t.Fatalf("весь мир: %q", m)
	}
	post("cidr", "203.0.113.0/24", "note", "офис")
	page := b.do("GET", "p", "/allow", nil).Body.String()
	if strings.Count(page, `value="remove"`) != 1 || !strings.Contains(page, "офис") {
		t.Fatal("кнопка «Убрать» — ровно у своей записи")
	}
	if m := post("cidr", "203.0.113.0/24", "do", "remove"); !strings.Contains(m, "Убрано") {
		t.Fatalf("%q", m)
	}
	if ok, _ := e.Allow.Allowed(netip.MustParseAddr("203.0.113.9")); ok {
		t.Fatal("запись осталась")
	}
	// Себя при включённой защите не запереть.
	b.ip = "203.0.113.77"
	e.Banner.FW = nopFW{}
	if err := e.SetMode("enforce"); err != nil {
		t.Fatal(err)
	}
	e.AddAllow("203.0.113.77", "я")
	if m := post("cidr", "203.0.113.77", "do", "remove"); !strings.Contains(m, "вы сейчас вошли") {
		t.Fatalf("убрал себя: %q", m)
	}
	e.AddAllow("203.0.113.0/24", "офис")
	if m := post("cidr", "203.0.113.77", "do", "remove"); !strings.Contains(m, "Убрано") {
		t.Fatalf("%q", m)
	}
}

// v0.8.4: забытое на основном правило уходит и со второго, своё — остаётся.
func TestForgottenRuleLeavesPeer(t *testing.T) {
	main, me := setup(t)
	peer, pe := setup(t)
	me.DecideRule("=/old-thing", "accept", "u")
	pe.DecideRule("=/own-thing", "accept", "u")
	if err := peer.applyShared(main.sharedSettings()); err != nil {
		t.Fatal(err)
	}
	if !pe.Scorer.Covers("/old-thing") {
		t.Fatal("правило не пришло")
	}
	me.DecideRule("=/old-thing", "", "u")
	if err := peer.applyShared(main.sharedSettings()); err != nil {
		t.Fatal(err)
	}
	if pe.Scorer.Covers("/old-thing") || !pe.Scorer.Covers("/own-thing") {
		t.Fatalf("%+v", pe.RulePaths())
	}
}

// v0.9: кнопка «Проверить фаервол» говорит правду.
func TestHealthCheckButton(t *testing.T) {
	s, e := setup(t)
	h := s.Panel()
	c := w0(t, h)
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(c)
	b := &visitor{h: h, ip: "192.0.2.1", ck: map[string][]*http.Cookie{"p": {c}}}
	press := func() string {
		w := b.do("POST", "p", "/health", url.Values{"csrf": {s.csrfToken(r)}})
		l, _ := url.QueryUnescape(w.Header().Get("Location"))
		return l
	}
	if l := press(); !strings.Contains(l, "e=Защита отключена") {
		t.Fatal(l)
	}
	e.Banner.FW = nopFW{}
	e.SetMode("enforce")
	if l := press(); !strings.Contains(l, "m=Фаервол проверен") {
		t.Fatal(l)
	}
	e.Banner.FW = goneFW{}
	if l := press(); !strings.Contains(l, "e=Баны не действуют") {
		t.Fatal(l)
	}
}

type goneFW struct{ brokenFW }

func (goneFW) Missing(ban.Bans) (string, error) { return "таблицы нет", nil }
