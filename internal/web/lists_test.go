package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/store"
)

// v0.8.4: баны — поиск, отбор по виду, страницы, продление; без «ещё ещё».
func TestBansList(t *testing.T) {
	s, _ := setup(t)
	h := s.Panel()
	c := pwLogin(t, h)
	now := time.Now()
	for i := 0; i < 90; i++ {
		reason := "ищет уязвимости: /.env (+50)"
		if i%3 == 0 {
			reason = "неверный пароль root по SSH (+40)"
		}
		s.S.AddBan(store.Ban{IP: fmt.Sprintf("203.0.113.%d", i+1), At: now.Add(-time.Duration(i) * time.Minute), Until: now.Add(23 * time.Hour), Reason: reason, Applied: true, By: "auto", Score: 60})
	}
	get := func(p string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", p, nil)
		r.AddCookie(c)
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d", p, w.Code)
		}
		return w.Body.String()
	}
	rows := func(b string) int { return strings.Count(b, `<div class="ban">`) }

	b := get("/bans")
	if rows(b) != banPage || !strings.Contains(b, "1–40 из 90") || !strings.Contains(b, `href="/bans?p=3"`) {
		t.Errorf("первая страница: %d строк", rows(b))
	}
	if strings.Contains(b, "ещё ещё") {
		t.Error("«ещё ещё» на экране банов")
	}
	if n := rows(get("/bans?p=3")); n != 10 {
		t.Errorf("третья страница: %d строк, а нужно 10", n)
	}
	if n := rows(get("/bans?p=99")); n != 10 {
		t.Errorf("страница за краем — последняя: %d", n)
	}
	if n := rows(get("/bans?kind=ssh_root")); n != 30 {
		t.Errorf("вид ssh_root: %d, а нужно 30", n)
	}
	if b := get("/bans?q=203.0.113.77"); rows(b) != 1 || !strings.Contains(b, "203.0.113.77") {
		t.Errorf("поиск по адресу: %d", rows(b))
	}
	if n := rows(get("/bans?q=" + url.QueryEscape("ПАРОЛЬ root"))); n != 30 {
		t.Errorf("поиск по причине без учёта регистра: %d", n)
	}

	csrf := s.csrfToken(func() *http.Request { r := httptest.NewRequest("GET", "/", nil); r.AddCookie(c); return r }())
	post := func(path, body string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", path, strings.NewReader(body+"&csrf="+csrf))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(c)
		h.ServeHTTP(w, r)
		return w.Header().Get("Location")
	}
	// Продление прибавляет к оставшемуся сроку и не плодит строк в списке.
	if l := post("/bans/extend", "target=203.0.113.5&add=7d&kind=scan"); !strings.Contains(l, "kind=scan") || !strings.Contains(l, "%D0%BF%D1%80%D0%BE%D0%B4%D0%BB") {
		t.Errorf("продление: %s", l)
	}
	act, _ := s.S.Bans(time.Now(), true, 1000)
	var until time.Time
	for _, b := range act {
		if b.IP == "203.0.113.5" && b.Until.After(until) {
			until = b.Until
		}
	}
	if d := time.Until(until); d < 7*24*time.Hour+22*time.Hour {
		t.Errorf("продлён лишь на %v", d)
	}
	if n := strings.Count(get("/bans?q=203.0.113.5"), ">203.0.113.5<"); n != 1 {
		t.Errorf("после продления адрес в списке %d раз", n)
	}
	if l := post("/bans/extend", "target=198.51.100.1&add=7d"); !strings.Contains(l, url.QueryEscape("действующего бана нет")) {
		t.Errorf("продление без бана: %s", l)
	}
	// Снятие возвращает на ту же выборку.
	if l := post("/bans/lift", "target=203.0.113.7&q=203.0.113&p=2"); !strings.Contains(l, "q=203.0.113") || !strings.Contains(l, "p=2") {
		t.Errorf("снятие потеряло отбор: %s", l)
	}
}

// v0.8.4: инциденты по дням, открыт только последний день.
func TestIncidentDays(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.Local)
	inc := []incident{{To: now, IPs: []string{"a", "b"}}, {To: now.Add(-time.Hour), IPs: []string{"c"}}, {To: now.Add(-26 * time.Hour), IPs: []string{"d"}}, {To: now.Add(-74 * time.Hour), IPs: []string{"e"}}}
	d := incidentDays(inc, now)
	if len(d) != 3 || d[0].Title != "Сегодня" || !d[0].Open || len(d[0].Inc) != 2 || d[0].Bans != 3 || d[1].Title != "Вчера" || d[1].Open || d[2].Title != "сб, 19.12" {
		t.Errorf("дни: %+v", d)
	}
	for n, want := range map[int]string{1: "атака", 3: "атаки", 5: "атак", 11: "атак", 21: "атака", 112: "атак"} {
		if g := plural(n, "атака", "атаки", "атак"); g != want {
			t.Errorf("plural(%d) = %s", n, g)
		}
	}
}

// v0.8.4: тяжёлые счётчики обзора живут statsTTL, потом считаются заново.
func TestSummaryStatsCache(t *testing.T) {
	s, _ := setup(t)
	now := time.Now()
	s.S.Batch([]store.Row{{TS: now, IP: "198.51.100.1", Source: "ssh", Kind: "ssh_fail"}}, nil)
	if st := s.sumStats(now); st.Fails != 1 {
		t.Fatalf("первый расчёт: %d", st.Fails)
	}
	s.S.Batch([]store.Row{{TS: now, IP: "198.51.100.2", Source: "ssh", Kind: "ssh_fail"}}, nil)
	if st := s.sumStats(now.Add(30 * time.Second)); st.Fails != 1 {
		t.Errorf("внутри минуты должен быть кеш: %d", st.Fails)
	}
	if st := s.sumStats(now.Add(statsTTL + time.Second)); st.Fails != 2 {
		t.Errorf("после минуты — пересчёт: %d", st.Fails)
	}
}

// v0.8.4: белый список по источникам, отказ — красным; повторные нарушители на «Банах».
func TestAllowGroupsAndRepeat(t *testing.T) {
	s, _ := setup(t)
	h := s.Panel()
	c := pwLogin(t, h)
	get := func(p string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", p, nil)
		r.AddCookie(c)
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
		return w.Body.String()
	}
	csrf := s.csrfToken(func() *http.Request { r := httptest.NewRequest("GET", "/", nil); r.AddCookie(c); return r }())
	post := func(body string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/allow", strings.NewReader(body+"&csrf="+csrf))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(c)
		h.ServeHTTP(w, r)
		return w.Header().Get("Location")
	}
	post("cidr=203.0.113.0/24&note=office")
	b := get("/allow")
	panel, built := strings.Index(b, "Добавлены в панели"), strings.Index(b, "Встроенные")
	if panel < 0 || built < 0 || panel > built {
		t.Fatalf("группы: панель %d, встроенные %d", panel, built)
	}
	if n := strings.Count(b, ">Убрать</button>"); n != 1 || strings.Index(b, ">Убрать</button>") > built {
		t.Errorf("кнопок «Убрать» %d, а нужна одна, в группе панели", n)
	}
	l := post("cidr=nonsense")
	if !strings.HasPrefix(l, "/allow?e=") {
		t.Fatalf("отказ ушёл как успех: %s", l)
	}
	if b := get(l); !strings.Contains(b, `class="banner bad"`) {
		t.Error("отказ не красным баннером")
	}

	now := time.Now()
	for i := 0; i < 3; i++ {
		s.S.AddBan(store.Ban{IP: "198.51.100.66", At: now.Add(-time.Duration(48-i*20) * time.Hour), Until: now.Add(-time.Duration(47-i*20) * time.Hour), Reason: "ищет уязвимости: /.env (+50)", Applied: true, By: "auto"})
	}
	s.S.AddBan(store.Ban{IP: "198.51.100.67", At: now.Add(-time.Hour), Until: now.Add(time.Hour), Reason: "один раз", Applied: true, By: "auto"})
	b = get("/bans?view=repeat")
	if strings.Count(b, `aria-current="page">`) != 0 && strings.Contains(b, `aria-current="page">Действуют`) {
		t.Error("на «Повторных» подсвечена вкладка «Действуют»")
	}
	if !strings.Contains(b, "198.51.100.66") || !strings.Contains(b, "3 бана") || strings.Contains(b, "198.51.100.67") {
		t.Errorf("повторные: %s", b[strings.Index(b, "Попадались"):][:400])
	}
	if b := get("/bans?view=repeat&q=203.0.113"); strings.Contains(b, "198.51.100.66") {
		t.Error("поиск в повторных не работает")
	}
}
