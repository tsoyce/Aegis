package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/ban"
	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/engine"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/store"
)

const tok = "0123456789abcdef0123456789abcdef"

func setup(t *testing.T) (*Server, *engine.Engine) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Panel.Password = "secret"
	// 192.0.2.1 — адрес httptest по умолчанию: тесты ходят «из дома».
	cfg.Allow.CIDRs = []string{"198.51.100.7", "192.0.2.1/32"}
	cfg.API.Sites = append(cfg.API.Sites, struct {
		Name  string `toml:"name"`
		Token string `toml:"token"`
	}{"id", tok})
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
	return s, e
}

func TestPanelNeedsLogin(t *testing.T) {
	s, _ := setup(t)
	h := s.Panel()
	for _, p := range []string{"/", "/feed", "/bans", "/ssh", "/ip/192.0.2.1"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != http.StatusSeeOther {
			t.Errorf("%s без входа: %d", p, w.Code)
		}
	}
	// Вход и все страницы рендерятся.
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/login", strings.NewReader("password=secret"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(w, r)
	c := w.Result().Cookies()
	if len(c) == 0 {
		t.Fatal("нет сессии после входа")
	}
	for _, p := range []string{"/", "/feed", "/bans", "/ssh", "/ip/192.0.2.1", "/bots", "/health", "/mode", "/incidents", "/find?q=nothing"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", p, nil)
		r.AddCookie(c[0])
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Errorf("%s: %d %s", p, w.Code, w.Body.String())
		}
	}
	// Действие без CSRF отклоняется.
	w = httptest.NewRecorder()
	r = httptest.NewRequest("POST", "/ip/192.0.2.1", strings.NewReader("do=ban"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(c[0])
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("бан без CSRF: %d", w.Code)
	}
}

func TestSiteAPI(t *testing.T) {
	s, e := setup(t)
	h := s.Panel()
	req := func(path, body, token string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		h.ServeHTTP(w, r)
		return w
	}
	if w := req("/v1/check", `{"ip":"192.0.2.1"}`, ""); w.Code != 401 {
		t.Fatalf("без токена: %d", w.Code)
	}
	if w := req("/v1/check", `{"ip":"192.0.2.1"}`, "чужой"); w.Code != 401 {
		t.Fatalf("чужой токен: %d", w.Code)
	}
	if w := req("/v1/events", `{"kind":"drop_table","ip":"192.0.2.1"}`, tok); w.Code != 400 {
		t.Fatalf("неизвестный вид: %d", w.Code)
	}
	if w := req("/v1/events", `{"kind":"login_fail","ip":"192.0.2.1"}`, tok); w.Code != 202 {
		t.Fatalf("событие: %d", w.Code)
	}
	ev := <-e.In
	if ev.Site != "id" || ev.Kind != event.AppLoginFail {
		t.Fatalf("сайт берётся из токена: %+v", ev)
	}
	for i := 0; i < 8; i++ {
		e.Handle(event.Event{Time: time.Now(), Source: event.SourceWeb, Kind: event.WebHit, IP: netip.MustParseAddr("192.0.2.9"), Path: "/x", Status: 200})
	}
	e.Handle(event.Event{Time: time.Now(), Source: event.SourceWeb, Kind: event.WebHit, IP: netip.MustParseAddr("192.0.2.9"), Path: "/.env", Status: 404})
	e.Handle(event.Event{Time: time.Now(), Source: event.SourceWeb, Kind: event.WebHit, IP: netip.MustParseAddr("192.0.2.9"), Path: "/.git/config", Status: 404})
	w := req("/v1/check", `{"ip":"192.0.2.9"}`, tok)
	if !strings.Contains(w.Body.String(), `"advice":"step_up"`) {
		t.Fatalf("две пробы сканера: %s", w.Body)
	}
	w = req("/v1/check", `{"ip":"198.51.100.7"}`, tok)
	if !strings.Contains(w.Body.String(), `"advice":"allow"`) || !strings.Contains(w.Body.String(), `"own":true`) {
		t.Fatalf("владелец: %s", w.Body)
	}
}

func TestModeSwitchNeedsOwnAddress(t *testing.T) {
	s, e := setup(t)
	e.Banner.FW = nopFW{}
	h := s.Panel()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/login", strings.NewReader("password=secret"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(w, r)
	c := w.Result().Cookies()[0]
	csrf := s.sign("c|" + c.Value)[:32]
	post := func(remote, realIP, body string) {
		r := httptest.NewRequest("POST", "/mode", strings.NewReader(body+"&csrf="+csrf))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = remote
		if realIP != "" {
			r.Header.Set("X-Real-IP", realIP)
		}
		r.AddCookie(c)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	post("127.0.0.1:5000", "192.0.2.77", "do=enforce&confirm=on") // чужой адрес за nginx
	if e.Mode() != "observe" {
		t.Fatal("баны включены с адреса вне белого списка")
	}
	post("127.0.0.1:5000", "198.51.100.7", "do=enforce") // без галочки
	if e.Mode() != "observe" {
		t.Fatal("баны включены без подтверждения")
	}
	post("192.0.2.77:5000", "198.51.100.7", "do=enforce&confirm=on") // X-Real-IP не с петли не верим
	if e.Mode() != "observe" {
		t.Fatal("поверили подделанному X-Real-IP")
	}
	post("127.0.0.1:5000", "198.51.100.7", "do=enforce&confirm=on")
	if e.Mode() != "enforce" {
		t.Fatal("свой адрес с подтверждением не включил баны")
	}
	post("127.0.0.1:5000", "198.51.100.7", "do=observe") // v0.4: с чужого адреса панель за замком
	if e.Mode() != "observe" {
		t.Fatal("выключение не сработало")
	}
	// v0.5.1: Aegis — защитник сервера: рубильник называется «защита».
	page := func() string {
		r := httptest.NewRequest("GET", "/mode", nil)
		r.RemoteAddr = "127.0.0.1:5000"
		r.Header.Set("X-Real-IP", "198.51.100.7")
		r.AddCookie(c)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Body.String()
	}
	if b := page(); !strings.Contains(b, "Защита отключена") || !strings.Contains(b, "Включить защиту") || strings.Contains(b, "Баны включены") {
		t.Fatal("экран «Режим» без слов про защиту")
	}
	post("127.0.0.1:5000", "198.51.100.7", "do=enforce&confirm=on")
	if b := page(); !strings.Contains(b, "Защита включена") || !strings.Contains(b, "Отключить защиту") {
		t.Fatal("включённая защита не названа защитой")
	}
}

// v0.8.3: защита включена, но nft не работает — панель не говорит «включена».
func TestBrokenFirewallShown(t *testing.T) {
	s, e := setup(t)
	e.Banner.FW = brokenFW{}
	if err := e.SetMode("enforce"); err == nil {
		t.Fatal("сломанный nft не дал ошибки")
	}
	for i := 0; i < 30; i++ {
		e.BadLine("example.com", "<script>x")
	}
	h := s.Panel()
	r := httptest.NewRequest("POST", "/login", strings.NewReader("password=secret"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	c := w.Result().Cookies()[0]
	for p, want := range map[string]string{"/": "Защита не работает", "/mode": "Защита не работает", "/health": "баны не действуют: nft сломан"} {
		r := httptest.NewRequest("GET", p, nil)
		r.AddCookie(c)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		b := w.Body.String()
		if !strings.Contains(b, want) || strings.Contains(b, ">Защита включена<") || strings.Contains(b, "<script>x") {
			t.Errorf("%s: нет «%s» или осталось «Защита включена»", p, want)
		}
		if p == "/health" && !strings.Contains(b, "30 из 30") {
			t.Error("непонятых строк не видно")
		}
	}
	sn := s.Snapshot()
	if x := sn.Sensors[len(sn.Sensors)-1]; !x.Bad || x.Err == "" {
		t.Errorf("второй сервер не сообщает о сломанном фаерволе: %+v", x)
	}
}

type brokenFW struct{ nopFW }

func (brokenFW) Setup([]netip.Prefix, ban.Bans) error { return errors.New("nft сломан") }

type nopFW struct{}

func (nopFW) Setup([]netip.Prefix, ban.Bans) error     { return nil }
func (nopFW) Missing(ban.Bans) (string, error)         { return "", nil }
func (nopFW) Ban(netip.Addr, time.Duration) error      { return nil }
func (nopFW) Unban(netip.Addr) error                   { return nil }
func (nopFW) BanNet(netip.Prefix, time.Duration) error { return nil }
func (nopFW) UnbanNet(netip.Prefix) error              { return nil }
func (nopFW) Teardown() error                          { return nil }

// v0.3: экран «Боты» — правила сохраняются целиком, опасное правило не
// проходит, заготовка для nginx появляется только при включённом применении.
func TestBotsRules(t *testing.T) {
	s, e := setup(t)
	e.Store.Batch(nil, map[store.Rollup]int{
		{Hour: time.Now().Truncate(time.Hour), Source: "bot", Kind: "meta-externalagent", Bucket: "example.com"}: 900,
		{Hour: time.Now().Truncate(time.Hour), Source: "bot", Kind: "curl", Bucket: "example.com"}:               5,
	})
	unit := filepath.Join(t.TempDir(), "aegis-nginx.path")
	old := NginxUnit
	NginxUnit = unit
	t.Cleanup(func() { NginxUnit = old })

	h := s.Panel()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/login", strings.NewReader("password=secret"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(w, r)
	c := w.Result().Cookies()[0]
	csrf := s.sign("c|" + c.Value)[:32]
	get := func() string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/bots", nil)
		r.AddCookie(c)
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("/bots: %d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	post := func(body string) {
		r := httptest.NewRequest("POST", "/bots", strings.NewReader(body+"&csrf="+csrf))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(c)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	page := get()
	if !strings.Contains(page, "example.com") || !strings.Contains(page, "meta-externalagent") || strings.Contains(page, ">curl<") {
		t.Fatalf("на экране нет ИИ-краулера по сайту или лишний бот:\n%s", page)
	}
	if !strings.Contains(page, "aegis nginx-enable") {
		t.Fatal("не сказано, что применение выключено")
	}
	stage := filepath.Join(e.Cfg.DataDir, "nginx", "http.conf")

	post("a%7C*%7Cmeta-externalagent=block&a%7Cexample.com%7CGPTBot=allow&a%7Cexample.com%7C*=")
	if rs, _ := e.Store.BotRules(); len(rs) != 2 {
		t.Fatalf("сохранено: %+v", rs)
	}
	if _, err := os.Stat(stage); err == nil {
		t.Fatal("заготовка для nginx без aegis nginx-enable")
	}

	post("a%7Cx.com%3B+%7D%7C*=block") // инъекция в имени сайта
	if rs, _ := e.Store.BotRules(); len(rs) != 2 {
		t.Fatalf("опасное правило изменило набор: %+v", rs)
	}

	os.WriteFile(unit, nil, 0o644)
	post("a%7C*%7Cmeta-externalagent=block")
	b, err := os.ReadFile(stage)
	if err != nil || !strings.Contains(string(b), "meta-externalagent$\" block") {
		t.Fatalf("заготовка: %v\n%s", err, b)
	}
	if rs, _ := e.Store.BotRules(); len(rs) != 1 {
		t.Fatalf("набор не заменён целиком: %+v", rs)
	}
	if a, _ := e.Store.Audit(10); len(a) != 2 || a[0].Action != "bots" || a[0].Who != "password" {
		t.Fatalf("журнал действий: %+v", a)
	}
}

// v0.3: «Здоровье» показывает ослепший датчик и действия людей.
func TestHealth(t *testing.T) {
	s, e := setup(t)
	e.Started = time.Now().Add(-time.Hour)
	e.Handle(event.Event{Time: time.Now(), Source: event.SourceSSH, Kind: event.SSHFail, IP: netip.MustParseAddr("203.0.113.9"), User: "root"})
	e.SensorFailed(event.SourceWeb, os.ErrPermission)
	e.Audit("tester", "ban", "203.0.113.9", "проверка")
	h := s.Panel()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/login", strings.NewReader("password=secret"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(w, r)
	w = httptest.NewRecorder()
	r = httptest.NewRequest("GET", "/health", nil)
	r.AddCookie(w0(t, h))
	h.ServeHTTP(w, r)
	body := w.Body.String()
	for _, want := range []string{"Требует внимания", "permission denied", "последнее"} {
		if !strings.Contains(body, want) {
			t.Errorf("нет %q на экране", want)
		}
	}
	// v0.7: действия людей — в «Панель → Журнал действий».
	w = httptest.NewRecorder()
	r = httptest.NewRequest("GET", "/audit", nil)
	r.AddCookie(w0(t, h))
	h.ServeHTTP(w, r)
	for _, want := range []string{"tester", "203.0.113.9", "проверка"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("журнал: нет %q", want)
		}
	}
}

func w0(t *testing.T, h http.Handler) *http.Cookie {
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/login", strings.NewReader("password=secret"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(w, r)
	return w.Result().Cookies()[0]
}
