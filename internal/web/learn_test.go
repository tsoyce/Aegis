package web

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/bridge"
	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/engine"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/store"
)

func setupLearn(t *testing.T, mod func(*config.Config)) *Server {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Panel.Password = "secret"
	cfg.Allow.CIDRs = []string{"192.0.2.1/32"}
	cfg.Bridge.Peers = []config.BridgePeer{{Name: "vpn", Secret: peerSecret}}
	cfg.Bridge.Name = "main"
	cfg.Learn.Enabled = true
	cfg.Learn.MaxStep = 100
	cfg.Learn.GuardMin = 0
	if mod != nil {
		mod(&cfg)
	}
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

// Общий опыт: улика со второго сервера становится причиной на основном, а
// улика основного уезжает второму в подписанном ответе.
func TestBridgeIntelExchange(t *testing.T) {
	s := setupLearn(t, nil)
	h := s.Panel()
	now := time.Now()
	s.E.Learn.Label(netip.MustParseAddr("203.0.113.77"), true, 1, "rule:scan", now)
	w := httptest.NewRecorder()
	snap := bridge.Snapshot{Intel: []bridge.Intel{
		{IP: "198.51.100.20", Source: "rule:ssh_root", At: now},
		{IP: "192.0.2.1", Source: "rule:ssh_root", At: now}, // свой адрес основного
	}}
	h.ServeHTTP(w, pushReq(t, snap, peerSecret, "203.0.113.50"))
	if w.Code != 202 {
		t.Fatalf("снимок: %d %s", w.Code, w.Body)
	}
	a := s.E.Learn.Explain(netip.MustParseAddr("198.51.100.20"), now)
	if a.Extra == 0 || !strings.Contains(a.Reasons[0].Text, "сервере vpn") {
		t.Fatalf("улика vpn не учтена: %+v", a)
	}
	if a := s.E.Learn.Explain(netip.MustParseAddr("192.0.2.1"), now); a.Extra != 0 {
		t.Fatalf("свой адрес получил улику: %+v", a)
	}
	var reply struct {
		Intel    []bridge.Intel `json:"intel"`
		IntelSig string         `json:"intel_sig"`
	}
	json.Unmarshal(w.Body.Bytes(), &reply)
	if len(reply.Intel) != 1 || reply.Intel[0].IP != "203.0.113.77" || reply.Intel[0].Server != "main" {
		t.Fatalf("ответ: %s", w.Body)
	}
	at := time.Now().UTC().Truncate(time.Second).Unix()
	if !bridge.VerifyIntel(peerSecret, "vpn", at, reply.Intel, reply.IntelSig) {
		t.Fatal("подпись ответа не сходится")
	}
}

func TestBridgeIntelOff(t *testing.T) {
	s := setupLearn(t, func(c *config.Config) { c.Bridge.Intel = false })
	s.E.Learn.Label(netip.MustParseAddr("203.0.113.77"), true, 1, "rule:scan", time.Now())
	w := httptest.NewRecorder()
	s.Panel().ServeHTTP(w, pushReq(t, bridge.Snapshot{Intel: []bridge.Intel{{IP: "198.51.100.20", Source: "rule:ssh_root", At: time.Now()}}}, peerSecret, "203.0.113.50"))
	if strings.Contains(w.Body.String(), "intel") {
		t.Fatalf("улики при intel=false: %s", w.Body)
	}
	if a := s.E.Learn.Explain(netip.MustParseAddr("198.51.100.20"), time.Now()); a.Extra != 0 {
		t.Fatalf("принята улика при intel=false: %+v", a)
	}
}

// Экран «Опыт»: открывается, предложение принимается щелчком, кампания
// получает решение человека.
func TestLearnScreen(t *testing.T) {
	s := setupLearn(t, nil)
	e := s.E
	t0 := time.Now().Add(-26 * time.Hour)
	for i := 0; i < 30; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.18.%d.9", i))
		for j, p := range []string{"/.hg/hgrc", "/backup", "/bk", "/old", "/wp", "/.env"} {
			e.Handle(event.Event{Time: t0.Add(time.Duration(i*10+j) * time.Second), Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: p, Status: 404})
		}
	}
	e.Flush()
	e.Learn.Sleep(t0.Add(22 * time.Hour))
	h := s.Panel()
	c := w0(t, h)
	get := func() string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/learn", nil)
		r.AddCookie(c)
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("/learn: %d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	body := get()
	for _, want := range []string{"Предложения правил", "/.hg/", "К-1", "Волна атак", "Общий опыт"} {
		if !strings.Contains(body, want) {
			t.Fatalf("на экране нет %q", want)
		}
	}
	csrf := s.sign("c|" + c.Value)[:32]
	post := func(form string) string {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/learn", strings.NewReader(form+"&csrf="+csrf))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(c)
		h.ServeHTTP(w, r)
		l, _ := url.QueryUnescape(w.Header().Get("Location"))
		return l
	}
	if l := post("do=accept&rule=" + url.QueryEscape("/.hg/")); !strings.Contains(l, "В правилах") {
		t.Fatalf("принять: %s", l)
	}
	if l := post("do=camp_good&camp=1"); !strings.Contains(l, "К-1: свои") {
		t.Fatalf("кампания: %s", l)
	}
	// v0.8: режим детектора из панели.
	if l := post("do=mode&det=paths&mode=advise"); !strings.Contains(l, "Пути: вполсилы") || e.Learn.Mode("paths") != "advise" {
		t.Fatalf("режим: %s (%s)", l, e.Learn.Mode("paths"))
	}
	if l := post("do=mode&det=siege&mode=advise"); !strings.Contains(l, "siege") || e.Learn.Mode("siege") != "shadow" {
		t.Fatalf("siege=advise: %s", l)
	}
	if l := post("do=hold"); !strings.Contains(l, "Снимок закреплён") || !strings.Contains(get(), "Снимок модели закреплён") {
		t.Fatalf("закрепить: %s", l)
	}
	if l := post("do=release"); !strings.Contains(l, "Закрепление снято") {
		t.Fatalf("снять: %s", l)
	}
	if l := post("do=rollback&version=7"); !strings.Contains(l, "снимка 7 нет") {
		t.Fatalf("откат к несуществующему: %s", l)
	}
	if l := post("do=camp_ban&camp=1"); !strings.Contains(l, "К-1: в бане сетей 30") {
		t.Fatalf("бан кампании: %s", l)
	}
	if !strings.Contains(get(), "выбрано в панели") {
		t.Fatal("не видно, что режим выбран в панели")
	}
	if a, _ := e.Store.Audit(10); len(a) < 3 {
		t.Fatalf("нет записей в журнале действий: %+v", a)
	}
	if !strings.Contains(get(), "в правилах") {
		t.Fatal("принятое правило не видно")
	}
}

// /v1/check: опыт в совете просит капчу раньше, чем адрес наберёт счёт.
func TestCheckAdviceFromExperience(t *testing.T) {
	s := setupLearn(t, func(c *config.Config) { c.Learn.Detectors["paths"] = "active" })
	e := s.E
	t0 := time.Now().Add(-26 * time.Hour)
	paths := []string{"/old/a.php", "/old/b.php", "/old/c.php", "/bk/x.zip"}
	for i := 0; i < 40; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.18.%d.9", i))
		for j, p := range append(append([]string{}, paths...), "/.env") {
			e.Handle(event.Event{Time: t0.Add(time.Duration(i*10+j) * time.Second), Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: p, Status: 404})
		}
	}
	e.Flush()
	e.Learn.Sleep(t0.Add(22 * time.Hour))
	ip := netip.MustParseAddr("203.0.113.66")
	for _, p := range paths {
		e.Handle(event.Event{Time: time.Now(), Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: p, Status: 200})
	}
	c := s.check(ip, "")
	if c.Advice != "step_up" {
		t.Fatalf("совет: %+v live=%.1f", c, e.IPSnapshot(ip).Learn.Live)
	}
	// Тот же адрес при опыте в тени — allow.
	s2 := setupLearn(t, nil)
	if c := s2.check(ip, ""); c.Advice != "allow" {
		t.Fatalf("тень: %+v", c)
	}
}
