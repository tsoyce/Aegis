package score

import (
	"net/netip"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/event"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func ssh(ip, user string, kind event.Kind, method string, t time.Time) event.Event {
	return event.Event{Time: t, Source: event.SourceSSH, Kind: kind, IP: netip.MustParseAddr(ip), User: user, Method: method}
}

func TestSSHBruteForceReachesBan(t *testing.T) {
	s := New()
	var st *State
	for i := 0; i < 6; i++ {
		st = s.Observe(ssh("192.0.2.1", "root", event.SSHFail, "password", t0.Add(time.Duration(i)*time.Second)))
	}
	sc := s.Score(st, t0.Add(10*time.Second))
	if s.Level(sc) != Ban {
		t.Fatalf("6 паролей root подряд: счёт %.1f, ждали бан", sc)
	}
	r := s.Reasons(st, t0.Add(10*time.Second))
	if len(r) != 1 || r[0].Key != "ssh_root" || r[0].Count != 6 {
		t.Fatalf("причины: %+v", r)
	}
}

func TestDecay(t *testing.T) {
	s := New()
	st := s.Observe(ssh("192.0.2.2", "root", event.SSHFail, "password", t0))
	if got := s.Score(st, t0.Add(time.Hour)); got < 7.9 || got > 8.1 {
		t.Fatalf("через час полураспада ждали 8, получили %.2f", got)
	}
	// Медленный перебор (раз в 20 минут) до бана не доходит.
	s = New()
	for i := 0; i < 30; i++ {
		st = s.Observe(ssh("192.0.2.3", "admin", event.SSHFail, "password", t0.Add(time.Duration(i)*20*time.Minute)))
	}
	if sc := s.Score(st, t0.Add(10*time.Hour)); s.Level(sc) == Ban {
		t.Fatalf("медленный перебор забанен: %.1f", sc)
	}
}

func TestKeyLoginClearsSSHReasons(t *testing.T) {
	s := New()
	s.Observe(ssh("192.0.2.4", "root", event.SSHFail, "password", t0))
	st := s.Observe(ssh("192.0.2.4", "root", event.SSHAccepted, "publickey", t0.Add(time.Second)))
	if sc := s.Score(st, t0.Add(2*time.Second)); sc != 0 {
		t.Fatalf("после входа по ключу счёт %.1f", sc)
	}
}

func web(ip, path string, status int, ua string, t time.Time) event.Event {
	return event.Event{Time: t, Source: event.SourceWeb, Kind: event.WebHit, IP: netip.MustParseAddr(ip), Path: path, Status: status, UA: ua, Site: "example.com"}
}

func TestScanner(t *testing.T) {
	s := New()
	var st *State
	for i, p := range []string{"/.env", "/.git/config", "/phpmyadmin/index.php"} {
		st = s.Observe(web("192.0.2.5", p, 404, "curl/8.5", t0.Add(time.Duration(i)*time.Second)))
	}
	if sc := s.Score(st, t0.Add(5*time.Second)); s.Level(sc) != Ban {
		t.Fatalf("три пробы сканера: %.1f", sc)
	}
	// Свой phpMyAdmin с ответом 200 счёт не копит, /.env — копит всегда.
	s = New()
	st = s.Observe(web("192.0.2.6", "/phpmyadmin/", 200, "Mozilla/5.0", t0))
	if sc := s.Score(st, t0); sc != 0 {
		t.Fatalf("живой phpMyAdmin: %.1f", sc)
	}
	st = s.Observe(web("192.0.2.6", "/.env", 200, "Mozilla/5.0", t0))
	if sc := s.Score(st, t0); sc == 0 {
		t.Fatal("/.env с ответом 200 не замечен")
	}
	// Обычная страница не копит счёт.
	st = s.Observe(web("192.0.2.7", "/deposits", 200, "Mozilla/5.0", t0))
	if s.Score(st, t0) != 0 {
		t.Fatal("обычный гость получил счёт")
	}
}

func TestFakeAndGenuineBot(t *testing.T) {
	s := New()
	ip := netip.MustParseAddr("192.0.2.8")
	st := s.FakeBot(ip, t0, "Googlebot", "evil.example")
	if s.Level(s.Score(st, t0)) != Ban {
		t.Fatal("самозванец не в бане")
	}
	s = New()
	ip = netip.MustParseAddr("192.0.2.9")
	s.GenuineBot(ip, t0)
	for i := 0; i < 500; i++ {
		st = s.Observe(web("192.0.2.9", "/p", 404, "Googlebot/2.1", t0.Add(time.Duration(i)*50*time.Millisecond)))
	}
	if sc := s.Score(st, t0.Add(time.Minute)); sc != 0 {
		t.Fatalf("настоящий Googlebot наказан за частоту: %.1f", sc)
	}
}

func TestRateAnd404(t *testing.T) {
	s := New()
	s.RateMin, s.Max404 = 10, 5
	var st *State
	for i := 0; i < 20; i++ {
		st = s.Observe(web("192.0.2.10", "/x", 404, "Mozilla/5.0", t0.Add(time.Duration(i)*time.Second)))
	}
	keys := map[string]bool{}
	for _, r := range s.Reasons(st, t0.Add(30*time.Second)) {
		keys[r.Key] = true
	}
	if !keys["rate"] || !keys["404"] {
		t.Fatalf("причины: %v", keys)
	}
}

func TestPruneBound(t *testing.T) {
	s := New()
	s.MaxIPs = 100
	for i := 0; i < 1000; i++ {
		a := netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
		s.Observe(event.Event{Time: t0.Add(time.Duration(i) * time.Second), Kind: event.WebHit, IP: a, Path: "/", Status: 200})
	}
	if s.Len() > 100 {
		t.Fatalf("в памяти %d адресов при пределе 100", s.Len())
	}
}

func TestXMLRPCBruteForce(t *testing.T) {
	s := New()
	var st *State
	for i := 0; i < 20; i++ {
		ev := web("192.0.2.20", "/xmlrpc.php", 200, "Mozilla/5.0", t0.Add(time.Duration(i)*3*time.Second))
		ev.Verb = "POST"
		st = s.Observe(ev)
	}
	if sc := s.Score(st, t0.Add(time.Minute)); s.Level(sc) != Ban {
		t.Fatalf("20 POST в xmlrpc.php за минуту: %.1f", sc)
	}
	// Один-два входа в WordPress — норма.
	s = New()
	for i := 0; i < 2; i++ {
		ev := web("192.0.2.21", "/wp-login.php", 302, "Mozilla/5.0", t0)
		ev.Verb = "POST"
		st = s.Observe(ev)
	}
	if sc := s.Score(st, t0); s.Level(sc) != OK {
		t.Fatalf("обычный вход в WordPress: %.1f", sc)
	}
}

func TestAppEvents(t *testing.T) {
	s := New()
	var st *State
	for i := 0; i < 15; i++ {
		st = s.Observe(event.Event{Time: t0, Source: event.SourceApp, Kind: event.AppLoginFail, Site: "id", IP: netip.MustParseAddr("192.0.2.30")})
	}
	if s.Level(s.Score(st, t0)) != Ban {
		t.Fatalf("15 неудачных входов: %.1f", s.Score(st, t0))
	}
	st = s.Observe(event.Event{Time: t0, Source: event.SourceApp, Kind: event.AppLoginOK, Site: "id", IP: netip.MustParseAddr("192.0.2.30")})
	if s.Level(s.Score(st, t0)) != Ban {
		t.Fatal("вход в свой аккаунт обнулил перебор")
	}
}

// v0.3: сеть хостинга — добавка один раз к первой плохой причине; обычные
// заходы и подтверждённые поисковики её не получают.
func TestDataCenter(t *testing.T) {
	s := New()
	dcIP := netip.MustParseAddr("203.0.113.5")
	s.Geo = func(ip netip.Addr) (string, bool) { return "DE · AS24940 Hetzner", ip == dcIP }
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	hit := func(ip netip.Addr, ev event.Event) *State {
		ev.IP, ev.Time = ip, t0
		return s.Observe(ev)
	}
	st := hit(dcIP, event.Event{Source: event.SourceWeb, Kind: event.WebHit, Path: "/", Status: 200})
	if s.Score(st, t0) != 0 {
		t.Fatal("обычный заход из облака получил очки")
	}
	for i := 0; i < 3; i++ {
		st = hit(dcIP, event.Event{Source: event.SourceSSH, Kind: event.SSHFail, User: "root"})
	}
	if got := s.Score(st, t0); got != 3*16+10 {
		t.Fatalf("SSH из облака: %.1f", got)
	}
	home := hit(netip.MustParseAddr("203.0.113.200"), event.Event{Source: event.SourceSSH, Kind: event.SSHFail, User: "root"})
	if s.Score(home, t0) != 16 {
		t.Fatal("домашний адрес получил добавку")
	}
	g := netip.MustParseAddr("203.0.113.6")
	s.Geo = func(netip.Addr) (string, bool) { return "US · AS15169 Google", true }
	s.GenuineBot(g, t0)
	gs := hit(g, event.Event{Source: event.SourceWeb, Kind: event.WebHit, Path: "/.env", Status: 404})
	for _, r := range s.Reasons(gs, t0) {
		if r.Key == "dc" {
			t.Fatal("подтверждённый поисковик получил «сеть хостинга»")
		}
	}
}

// v0.7: «=/путь» — точное совпадение (принятые предложения опыта):
// «/old» не ловит «/older-posts» и живую страницу с ответом 200.
func TestExactScannerRule(t *testing.T) {
	s := New()
	s.Scanner = []string{"=/old", "=/.secret"}
	cases := []struct {
		path   string
		status int
		want   bool
	}{
		{"/old", 404, true}, {"/OLD?x=1", 404, true}, {"/old", 200, false},
		{"/older-posts", 404, false}, {"/a/old", 404, false},
		{"/.secret", 200, true}, // точечный файл — при любом ответе
	}
	for _, c := range cases {
		if got := s.scannerHit(c.path, c.status) != ""; got != c.want {
			t.Errorf("%s %d: %v, ждали %v", c.path, c.status, got, c.want)
		}
	}
}

// v0.8.3: шаблоны ищутся в пути, а не в запросе после «?».
func TestScannerPathOnly(t *testing.T) {
	s := New()
	cases := []struct {
		path   string
		status int
		want   bool
	}{
		{"/search?q=/.env", 200, false}, {"/search?q=/phpmyadmin", 404, false}, {"/p#/.git/config", 404, false},
		{"/.env?x=1", 200, true}, {"/%2eenv", 404, true}, {"/%2E%67it/config", 404, true}, {"/a%zz/.env", 404, true},
		{"/app/.env", 404, true},
	}
	for _, c := range cases {
		if got := s.scannerHit(c.path, c.status) != ""; got != c.want {
			t.Errorf("%s %d: %v, ждали %v", c.path, c.status, got, c.want)
		}
	}
}

// v0.8.3: подтверждённому поисковику пути сканеров простительны, перебор — нет.
func TestGenuineBotScanPaths(t *testing.T) {
	s := New()
	ip := netip.MustParseAddr("192.0.2.40")
	s.Observe(web(ip.String(), "/.env", 404, "Googlebot/2.1", t0)) // до ответа DNS
	s.GenuineBot(ip, t0)
	var st *State
	for i := 0; i < 5; i++ {
		st = s.Observe(web(ip.String(), "/.git/config", 404, "Googlebot/2.1", t0))
	}
	if sc := s.Score(st, t0); sc != 0 {
		t.Fatalf("поисковик наказан за чужие ссылки: %.0f", sc)
	}
	ev := web(ip.String(), "/xmlrpc.php", 200, "Googlebot/2.1", t0)
	ev.Verb = "POST"
	if st = s.Observe(ev); s.Score(st, t0) == 0 {
		t.Fatal("перебор паролей простили")
	}
}

// v0.9: поток одноразовых адресов не вытесняет нарушителя из памяти.
func TestPruneKeepsOffender(t *testing.T) {
	s := New()
	s.MaxIPs = 100
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	bad := netip.MustParseAddr("203.0.113.1")
	for i := 0; i < 3; i++ {
		s.Observe(event.Event{Time: t0, Source: event.SourceSSH, Kind: event.SSHFail, IP: bad, User: "root"})
	}
	for i := 0; i < 1000; i++ {
		s.Observe(event.Event{Time: t0.Add(time.Duration(i) * time.Second), Source: event.SourceWeb, Kind: event.WebHit,
			IP: netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)}), Path: "/", Status: 200})
	}
	if s.Len() > 101 || s.Get(bad) == nil || !s.Get(bad).Has("ssh_root") {
		t.Fatalf("адресов %d, нарушитель забыт: %v", s.Len(), s.Get(bad) == nil)
	}
}
