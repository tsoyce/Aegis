package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v0.4: замок панели. Проверки идут «через nginx»: запрос с петли и
// X-Real-IP, как на сервере.
func TestPanelLock(t *testing.T) {
	s, e := setup(t)
	h := s.Panel()
	const home, street = "198.51.100.7", "203.0.113.50"

	do := func(method, path, realIP string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		var body *strings.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		} else {
			body = strings.NewReader("")
		}
		r := httptest.NewRequest(method, path, body)
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("X-Real-IP", realIP)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	cookie := func(w *httptest.ResponseRecorder, name string) *http.Cookie {
		for _, c := range w.Result().Cookies() {
			if c.Name == name {
				return c
			}
		}
		return nil
	}
	csrfOf := func(c *http.Cookie) string { return s.sign("c|" + c.Value)[:32] }

	// Замок закрыт: снаружи 403 до входа, API сайтов и обратный канал SSO — мимо замка.
	if w := do("GET", "/login", street, nil); w.Code != 403 || !strings.Contains(w.Body.String(), "Вход закрыт") {
		t.Fatalf("закрытый замок снаружи: %d", w.Code)
	}
	if w := do("POST", "/v1/check", street, nil); w.Code == 403 && strings.Contains(w.Body.String(), "Вход закрыт") {
		t.Fatal("API сайтов закрыто замком")
	}
	if w := do("POST", "/sso/backchannel.php", street, url.Values{}); strings.Contains(w.Body.String(), "Вход закрыт") {
		t.Fatal("обратный канал SSO закрыт замком")
	}
	// Манифест портала и логотип нужны SSO-провайдеру — мимо замка.
	if w := do("GET", "/.well-known/sso-portal.json", street, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"sso_portal":1`) {
		t.Fatalf("манифест портала: %d %s", w.Code, w.Body.String())
	}
	if w := do("GET", "/static/logo.png", street, nil); w.Code != 200 || w.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("логотип: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	if w := do("GET", "/login", home, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `name="password"`) {
		t.Fatalf("дома нет входа паролем: %d", w.Code)
	}

	// Без SSO замок не открыть: снаружи остался бы только пароль.
	if _, err := s.SetOpen(time.Hour, "t"); err == nil {
		t.Fatal("замок открылся без SSO")
	}
	s.SSO.Issuer = "https://id.example"
	os.WriteFile(filepath.Join(e.Cfg.DataDir, "sso.json"), []byte(`{"client_id":"c1","app_name":"ID"}`), 0o600)

	// Вход паролем дома.
	w := do("POST", "/login", home, url.Values{"password": {"secret"}})
	pw := cookie(w, "aegis")
	if pw == nil {
		t.Fatal("нет сессии по паролю")
	}
	if w := do("GET", "/access", home, nil, pw); w.Code != 200 || !strings.Contains(w.Body.String(), "Вход только с доверенных мест") {
		t.Fatalf("экран «Доступ»: %d", w.Code)
	}
	// Открыть на час.
	do("POST", "/access", home, url.Values{"csrf": {csrfOf(pw)}, "do": {"open:1h"}}, pw)
	if u := s.OpenUntil(); u.IsZero() || time.Until(u) > time.Hour+time.Minute {
		t.Fatalf("не открылся на час: %v", u)
	}
	// Снаружи: страница входа без пароля, пароль отклоняется, установка SSO закрыта.
	if w := do("GET", "/login", street, nil); w.Code != 200 || strings.Contains(w.Body.String(), `name="password"`) {
		t.Fatalf("открытый замок снаружи: %d, пароль виден", w.Code)
	}
	if w := do("POST", "/login", street, url.Values{"password": {"secret"}}); w.Code != 403 {
		t.Fatalf("пароль снаружи: %d", w.Code)
	}
	if w := do("GET", "/sso/install.php?ticket=x", street, nil); w.Code != 403 {
		t.Fatalf("установка SSO снаружи: %d", w.Code)
	}
	// Сессия по паролю, унесённая наружу, не работает.
	if w := do("GET", "/", street, nil, pw); w.Code != http.StatusSeeOther {
		t.Fatalf("парольная сессия снаружи: %d", w.Code)
	}

	// Вход через SSO снаружи (сессию выдаём напрямую) — запоминаем сеть и устройство.
	rec := httptest.NewRecorder()
	s.startSession(rec, httptest.NewRequest("GET", "/", nil), "user-1")
	ss := cookie(rec, "aegis")
	cs := csrfOf(ss)
	for _, bad := range []string{"net:203.0.0.0/16", "net:192.0.2.0/24"} {
		do("POST", "/access", street, url.Values{"csrf": {cs}, "do": {bad}}, ss)
	}
	if tr, _ := e.Store.Trusts(); len(tr) != 0 {
		t.Fatalf("принята широкая или чужая сеть: %+v", tr)
	}
	do("POST", "/access", street, url.Values{"csrf": {cs}, "do": {"net:203.0.113.0/24"}, "note": {"офис"}}, ss)
	w = do("POST", "/access", "192.0.2.200", url.Values{"csrf": {cs}, "do": {"device"}, "note": {"телефон"}}, ss)
	dev := cookie(w, devCookie)
	if dev == nil || !dev.HttpOnly {
		t.Fatal("устройство не запомнено")
	}
	if tr, _ := e.Store.Trusts(); len(tr) != 2 || strings.Contains(tr[0].Value+tr[1].Value, dev.Value) {
		t.Fatalf("доверие: %+v (ключ устройства не должен лежать в базе)", tr)
	}

	// Закрыть замок.
	do("POST", "/access", street, url.Values{"csrf": {cs}, "do": {"lock"}}, ss)
	if !s.OpenUntil().IsZero() {
		t.Fatal("замок не закрылся")
	}
	if w := do("GET", "/login", "203.0.113.99", nil); w.Code != 200 {
		t.Fatalf("доверенная сеть за закрытым замком: %d", w.Code)
	}
	if w := do("GET", "/login", "192.0.2.201", nil, dev); w.Code != 200 {
		t.Fatalf("запомненное устройство из другой сети: %d", w.Code)
	}
	if w := do("GET", "/login", "192.0.2.201", nil, &http.Cookie{Name: devCookie, Value: strings.Repeat("0", 64)}); w.Code != 403 {
		t.Fatalf("поддельное устройство: %d", w.Code)
	}

	// Срок вышел — замок закрыт сам.
	os.WriteFile(s.lockPath(), []byte(`{"open_until":"2020-01-01T00:00:00Z"}`), 0o600)
	if !s.OpenUntil().IsZero() {
		t.Fatal("просроченный замок открыт")
	}
	// Не дольше суток.
	until, _ := s.SetOpen(100*time.Hour, "t")
	if time.Until(until) > 24*time.Hour+time.Minute {
		t.Fatalf("открыт дольше суток: %v", until)
	}
	if a, _ := e.Store.Audit(50); len(a) < 5 {
		t.Fatalf("журнал: %d записей", len(a))
	}
}
