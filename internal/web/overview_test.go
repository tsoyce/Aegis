package web

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/store"
)

// v0.6: баны склеиваются в кампании по виду и паузе.
func TestIncidents(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	b := func(min int, ip, reason, by string, applied bool) store.Ban {
		return store.Ban{IP: ip, At: now.Add(time.Duration(-min) * time.Minute), Reason: reason, By: by, Applied: applied}
	}
	bans := []store.Ban{
		// Перебор root: три адреса двух сетей подряд — одна кампания.
		b(300, "203.0.113.1", "неверный пароль root по SSH (+40)", "auto", true),
		b(290, "203.0.113.2", "неверный пароль root по SSH (+40)", "auto", true),
		b(280, "198.51.100.3", "неверный пароль root по SSH (+40); сеть хостинга: X (+15)", "auto", true),
		// Тот же вид после паузы больше часа — новая кампания.
		b(100, "198.51.100.4", "неверный пароль root по SSH (+40)", "auto", false),
		b(200, "192.0.2.0/24", "из подсети забанено 3 адресов за 24 ч: 1, 2, 3", "auto", true),
		b(50, "192.0.2.9", "вручную", "manual", true),
		b(3000, "192.0.2.10", "ищет уязвимости: /.env (+50)", "auto", true), // старше окна
	}
	inc := incidents(bans, now.Add(-24*time.Hour))
	if len(inc) != 4 {
		t.Fatalf("кампаний %d, а нужно 4: %+v", len(inc), inc)
	}
	if inc[0].Key != "manual" || inc[1].Key != "ssh_root" || inc[1].N() != 1 || inc[1].OutText() != "был бы бан" {
		t.Errorf("порядок или итог: %+v", inc[:2])
	}
	root := inc[3]
	if root.Key != "ssh_root" || root.N() != 3 || root.Nets != 2 || root.Applied != 3 {
		t.Errorf("перебор root: %+v", root)
	}
	if s := root.Summary(); !strings.Contains(s, "3 адресов из 2 сетей") || strings.Contains(s, "(+") {
		t.Errorf("сводка: %q", s)
	}
	if inc[2].Key != "crowd" || inc[2].OutText() != "бан сети" || strings.Contains(inc[2].Summary(), ": 1, 2") {
		t.Errorf("толпа: %+v %q", inc[2], inc[2].Summary())
	}
	if inc[0].Href() != "/ip/192.0.2.9" || root.Href() != "/bans?kind=ssh_root&view=past" {
		t.Errorf("ссылки: %s %s", inc[0].Href(), root.Href())
	}
}

// v0.6: поиск из шапки ведёт адрес в карточку, сайт — в ленту.
func TestFind(t *testing.T) {
	s, _ := setup(t)
	h := s.Panel()
	c := pwLogin(t, h)
	s.S.Batch([]store.Row{{TS: time.Now(), IP: "198.51.100.1", Source: "web", Kind: "web_hit", Site: "shop.example"}}, nil)
	for q, want := range map[string]string{
		"192.0.2.5":     "/ip/192.0.2.5",
		"2001:db8::1":   "/ip/2001:db8::1",
		"192.0.2.5/32":  "/ip/192.0.2.5",
		"SHOP.example":  "/feed?site=shop.example",
		" 203.0.113.7 ": "/ip/203.0.113.7",
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/find?q="+strings.ReplaceAll(q, " ", "+"), nil)
		r.AddCookie(c)
		h.ServeHTTP(w, r)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
			t.Errorf("%q → %d %s, а нужно %s", q, w.Code, w.Header().Get("Location"), want)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/find?q=shop", nil)
	r.AddCookie(c)
	h.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "shop.example") {
		t.Errorf("подсказка сайта: %d", w.Code)
	}
}

func pwLogin(t *testing.T, h http.Handler) *http.Cookie {
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/login", strings.NewReader("password=secret"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(w, r)
	c := w.Result().Cookies()
	if len(c) == 0 {
		t.Fatal("нет сессии")
	}
	return c[0]
}

// v0.6.3: разделы и вкладки строятся по странице; белый список — на своём экране;
// щит на обзоре возвращает на обзор.
func TestSections(t *testing.T) {
	s, _ := setup(t)
	// v0.7: с экраном «Опыт» у «Защиты» пятая вкладка.
	if sec, tabs := s.nav("bans"); sec != "protect" || len(tabs) != 5 || !tabs[1].On || tabs[1].Href != "/bans" || tabs[4].Href != "/learn" {
		t.Errorf("баны: %s %+v", sec, tabs)
	}
	if sec, tabs := s.nav("server"); sec != "servers" || !tabs[0].On {
		t.Errorf("сервер: %s %+v", sec, tabs)
	}
	if sec, _ := s.nav("ip"); sec != "events" {
		t.Errorf("карточка адреса: %s", sec)
	}
	h := s.Panel()
	c := pwLogin(t, h)
	csrf := s.csrfToken(func() *http.Request { r := httptest.NewRequest("GET", "/", nil); r.AddCookie(c); return r }())
	post := func(path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", path, strings.NewReader(body+"&csrf="+csrf))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(c)
		h.ServeHTTP(w, r)
		return w
	}
	if w := post("/allow", "cidr=203.0.113.0/24&note=office"); w.Code != http.StatusSeeOther || !s.E.Allow.Prefixes()[len(s.E.Allow.Prefixes())-1].Contains(netip.MustParseAddr("203.0.113.5")) {
		t.Errorf("белый список: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := post("/allow", "cidr=nonsense"); !strings.Contains(w.Header().Get("Location"), "/allow?e=") {
		t.Errorf("мусор в белый список: %s", w.Header().Get("Location"))
	}
	if w := post("/mode", "do=observe&back=/"); !strings.HasPrefix(w.Header().Get("Location"), "/?m=") {
		t.Errorf("щит на обзоре: %s", w.Header().Get("Location"))
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/allow", nil)
	r.AddCookie(c)
	h.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), "office") || !strings.Contains(w.Body.String(), `aria-current="page">Белый список`) {
		t.Errorf("экран белого списка")
	}
}

// v0.6.3: карточка адреса с историей отдаётся целиком. До 0.6.3 строка истории
// (шаблон "row" в ip.html) обращалась к .Snap и падала на store.Row.
func TestIPCardHistory(t *testing.T) {
	s, _ := setup(t)
	h := s.Panel()
	c := pwLogin(t, h)
	now := time.Now()
	s.S.Batch([]store.Row{
		{TS: now.Add(-time.Minute), IP: "203.0.113.9", Source: "ssh", Kind: "ssh_fail", User: "admin"},
		{TS: now, IP: "203.0.113.9", Source: "web", Kind: "web_hit", Site: "shop.example", Path: "/.env", Status: 404},
	}, nil)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/ip/203.0.113.9", nil)
	r.AddCookie(c)
	h.ServeHTTP(w, r)
	if b := w.Body.String(); w.Code != 200 || !strings.Contains(b, "/.env") || strings.Contains(b, "can't evaluate") {
		t.Fatalf("карточка адреса: %d %.300s", w.Code, b)
	}
}

// v0.7.1: на каждой странице после входа видна версия (понятно, встало ли обновление),
// а в текстах нет жаргона прежних версий: «замок», «тень/совет/бой», «гости», «ты».
func TestWording(t *testing.T) {
	s, _ := setup(t)
	old := Version
	Version = "9.9.9-test"
	defer func() { Version = old }()
	h := s.Panel()
	get := func(p string, c *http.Cookie) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", p, nil)
		if c != nil {
			r.AddCookie(c)
		}
		h.ServeHTTP(w, r)
		return w.Body.String()
	}
	// До входа версию не показываем: посторонним она подсказала бы, что ломать.
	if b := get("/login", nil); strings.Contains(b, "9.9.9-test") {
		t.Errorf("/login показывает версию")
	}
	c := pwLogin(t, h)
	bad := []string{"замк", "Замок", "замок", ">тень<", "в тени", "совет", " бою", "SSH мимо", "гост", " ты ", "Ты ", "Твой", "твой", "снимок", "Рубильник", "Пауза после", "Кто приходил"}
	for _, p := range []string{"/", "/incidents", "/feed", "/ssh", "/ip/192.0.2.1", "/mode", "/bans", "/allow", "/bots", "/learn", "/servers", "/health", "/access", "/audit", "/find?q=nothing"} {
		b := get(p, c)
		if !strings.Contains(b, `class="ver"`) || !strings.Contains(b, "v9.9.9-test") {
			t.Errorf("%s: нет версии", p)
		}
		for _, w := range bad {
			if strings.Contains(b, w) {
				t.Errorf("%s: старое слово %q", p, w)
			}
		}
	}
}
