package engine

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/ban"
	"github.com/tsoyce/aegis/internal/bots"
	"github.com/tsoyce/aegis/internal/config"
	"github.com/tsoyce/aegis/internal/event"
	"github.com/tsoyce/aegis/internal/store"
)

type fw struct {
	bans     map[netip.Addr]time.Duration
	nets     map[netip.Prefix]time.Duration
	setups   int
	gone     bool  // таблицу сбросили снаружи
	fail     error // nft не работает
	teardown int
}

func (f *fw) Setup(_ []netip.Prefix, b ban.Bans) error {
	if f.fail != nil {
		return f.fail
	}
	f.setups++
	f.gone, f.bans, f.nets = false, b.IPs, b.Nets
	return nil
}
func (f *fw) Missing(b ban.Bans) (string, error) {
	if f.gone {
		return "таблицы нет", nil
	}
	for ip := range b.IPs {
		if _, ok := f.bans[ip]; !ok {
			return "нет бана " + ip.String(), nil
		}
	}
	return "", f.fail
}
func (f *fw) Ban(ip netip.Addr, ttl time.Duration) error {
	if f.gone {
		return errors.New("нет таблицы")
	}
	f.bans[ip] = ttl
	return nil
}
func (f *fw) Unban(ip netip.Addr) error { delete(f.bans, ip); return nil }
func (f *fw) BanNet(p netip.Prefix, ttl time.Duration) error {
	if f.nets == nil {
		f.nets = map[netip.Prefix]time.Duration{}
	}
	f.nets[p] = ttl
	return nil
}
func (f *fw) UnbanNet(p netip.Prefix) error { delete(f.nets, p); return nil }
func (f *fw) Teardown() error               { f.teardown++; f.bans = map[netip.Addr]time.Duration{}; return nil }

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

const owner = "198.51.100.7"

func newEngine(t *testing.T, mode string) (*Engine, *fw, *store.Store) {
	t.Helper()
	cfg := config.Default()
	cfg.Mode = mode
	cfg.DataDir = t.TempDir()
	cfg.Allow.CIDRs = []string{owner}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &fw{bans: map[netip.Addr]time.Duration{}}
	e, err := New(cfg, st, f)
	if err != nil {
		t.Fatal(err)
	}
	now := t0
	e.Now = func() time.Time { return now }
	if err := e.Setup(); err != nil {
		t.Fatal(err)
	}
	return e, f, st
}

func brute(e *Engine, ip string, n int, at time.Time) {
	for i := 0; i < n; i++ {
		e.Handle(event.Event{Time: at.Add(time.Duration(i) * time.Second), Source: event.SourceSSH, Kind: event.SSHFail,
			IP: netip.MustParseAddr(ip), User: "root", Method: "password"})
	}
	e.flush()
}

func TestObserveRecordsButNeverBans(t *testing.T) {
	e, f, st := newEngine(t, "observe")
	brute(e, "203.0.113.1", 10, t0)
	if len(f.bans) != 0 || f.setups != 0 {
		t.Fatalf("режим наблюдения тронул фаервол: %v, setup=%d", f.bans, f.setups)
	}
	bs, _ := st.Bans(t0, true, 10)
	if len(bs) != 1 || bs[0].Applied || !strings.Contains(bs[0].Reason, "root") {
		t.Fatalf("запись «был бы бан»: %+v", bs)
	}
	if n, _ := st.Count("ssh", "ssh_fail", t0.Add(-time.Hour)); n != 10 {
		t.Fatalf("счётчик ssh_fail %d, ждали 10 (сверка с journald)", n)
	}
}

func TestEnforceBansAndEscalates(t *testing.T) {
	e, f, st := newEngine(t, "enforce")
	ip := netip.MustParseAddr("203.0.113.2")
	brute(e, ip.String(), 6, t0)
	if f.bans[ip] != 10*time.Minute {
		t.Fatalf("первый бан: %v", f.bans[ip])
	}
	// Срок истёк — снова перебор: бан на час.
	later := t0.Add(20 * time.Minute)
	e.Now = func() time.Time { return later }
	brute(e, ip.String(), 6, later)
	if f.bans[ip] != time.Hour {
		t.Fatalf("второй бан: %v", f.bans[ip])
	}
	if st.BanCount(ip.String(), t0.Add(-time.Hour)) != 2 {
		t.Fatal("баны не записаны")
	}
}

func TestOwnerCannotBeBanned(t *testing.T) {
	e, f, st := newEngine(t, "enforce")
	brute(e, owner, 50, t0)
	for _, p := range []string{"/.env", "/.git/config", "/phpmyadmin/"} {
		e.Handle(event.Event{Time: t0, Source: event.SourceWeb, Kind: event.WebHit, IP: netip.MustParseAddr(owner), Path: p, Status: 404})
	}
	if _, err := e.ManualBan(netip.MustParseAddr(owner), time.Hour, ""); err == nil {
		t.Fatal("ручной бан владельца прошёл")
	}
	if len(f.bans) != 0 {
		t.Fatalf("владелец забанен: %v", f.bans)
	}
	if bs, _ := st.Bans(t0, false, 10); len(bs) != 0 {
		t.Fatalf("на владельца записан бан: %+v", bs)
	}
}

func TestFakeGooglebotBanned(t *testing.T) {
	e, f, _ := newEngine(t, "enforce")
	ip := netip.MustParseAddr("203.0.113.3")
	e.Handle(event.Event{Time: t0, Source: event.SourceWeb, Kind: event.WebHit, IP: ip, Path: "/", Status: 200, UA: "Mozilla/5.0 (compatible; Googlebot/2.1)"})
	if !e.pending[ip] {
		t.Fatal("поисковик не отправлен на проверку")
	}
	e.applyVerdict(verifyResult{verifyJob{ip, bots.Identify("Googlebot")}, bots.Fake, "evil.example"})
	if _, ok := f.bans[ip]; !ok {
		t.Fatal("самозванец не забанен")
	}
	real := netip.MustParseAddr("203.0.113.4")
	e.Handle(event.Event{Time: t0, Source: event.SourceWeb, Kind: event.WebHit, IP: real, Path: "/", Status: 200, UA: "Googlebot/2.1"})
	e.applyVerdict(verifyResult{verifyJob{real, bots.Identify("Googlebot")}, bots.Genuine, "crawl.googlebot.com"})
	if _, ok := f.bans[real]; ok {
		t.Fatal("настоящий Googlebot забанен")
	}
	if st := e.Scorer.Get(real); st == nil || st.BotOK != bots.Genuine {
		t.Fatal("настоящий Googlebot не отмечен поисковиком")
	}
	// v0.8.3: взломщик паролей с UA Googlebot, чей DNS сошёлся, поисковиком не становится.
	scan := netip.MustParseAddr("203.0.113.6")
	for _, v := range []string{"GET", "POST"} {
		e.Handle(event.Event{Time: t0, Source: event.SourceWeb, Kind: event.WebHit, IP: scan, Verb: v, Path: "/xmlrpc.php", Status: 403, UA: "Googlebot/2.1"})
	}
	e.applyVerdict(verifyResult{verifyJob{scan, bots.Identify("Googlebot")}, bots.Genuine, "x.example"})
	if st := e.Scorer.Get(scan); st == nil || st.BotOK == bots.Genuine {
		t.Fatal("атаковавший адрес признан поисковиком")
	}
}

func TestPanicStopsBans(t *testing.T) {
	e, f, _ := newEngine(t, "enforce")
	brute(e, "203.0.113.5", 6, t0)
	if len(f.bans) != 1 {
		t.Fatal("нет бана до panic")
	}
	if err := Panic(e.Cfg, f); err != nil {
		t.Fatal(err)
	}
	if f.teardown != 1 || len(f.bans) != 0 || !e.Paused() {
		t.Fatal("panic не снял правила")
	}
	brute(e, "203.0.113.6", 10, t0)
	if len(f.bans) != 0 {
		t.Fatal("после panic баны ставятся")
	}
	if err := e.Resume(); err != nil || e.Paused() {
		t.Fatal("resume")
	}
	if _, ok := f.bans[netip.MustParseAddr("203.0.113.5")]; !ok {
		t.Fatal("после resume действующий бан не восстановлен")
	}
}

func TestBotsNotStoredRaw(t *testing.T) {
	e, _, st := newEngine(t, "observe")
	e.Handle(event.Event{Time: t0, Source: event.SourceWeb, Kind: event.WebHit, IP: netip.MustParseAddr("203.0.113.7"), Path: "/", Status: 200, UA: "meta-externalagent/1.1", Site: "example.com"})
	e.Handle(event.Event{Time: t0, Source: event.SourceWeb, Kind: event.WebHit, IP: netip.MustParseAddr("203.0.113.8"), Path: "/", Status: 200, UA: "Mozilla/5.0 Safari", Site: "example.com"})
	e.flush()
	// v0.3: боты по сайтам — для экрана «Боты»; люди туда не попадают.
	hits, _ := st.BotHits(t0.Add(-time.Hour))
	if len(hits) != 1 || hits[0] != (store.BotHit{Site: "example.com", Bot: "meta-externalagent", N: 1}) {
		t.Fatalf("боты по сайтам: %+v", hits)
	}
	rows, _, _ := st.Recent(store.Filter{})
	if len(rows) != 1 || rows[0].IP != "203.0.113.8" {
		t.Fatalf("сырьё: %+v", rows)
	}
	if h := st.Hourly("web", "web_hit", t0, 1); h[0] != 2 {
		t.Fatalf("свёртка: %v", h)
	}
}

var _ ban.Firewall = (*fw)(nil)

func TestSetMode(t *testing.T) {
	e, f, st := newEngine(t, "observe")
	brute(e, "203.0.113.40", 10, t0) // «был бы бан»
	if err := e.SetMode("enforce"); err != nil {
		t.Fatal(err)
	}
	if len(f.bans) != 0 {
		t.Fatalf("запись наблюдения ушла в фаервол: %v", f.bans)
	}
	brute(e, "203.0.113.41", 10, t0.Add(time.Minute))
	if _, ok := f.bans[netip.MustParseAddr("203.0.113.41")]; !ok {
		t.Fatal("после включения новые нарушители не банятся")
	}
	// Режим переживает перезапуск: читается из data_dir, а не из конфига.
	e2, err := New(e.Cfg, st, f)
	if err != nil || e2.Mode() != "enforce" {
		t.Fatalf("режим после перезапуска: %v %s", err, e2.Mode())
	}
	if err := e.SetMode("observe"); err != nil || f.teardown == 0 {
		t.Fatal("выключение не сняло таблицу")
	}
	brute(e, "203.0.113.42", 10, t0.Add(2*time.Minute))
	if _, ok := f.bans[netip.MustParseAddr("203.0.113.42")]; ok {
		t.Fatal("в наблюдении поставлен бан")
	}
	if e.SetMode("chaos") == nil {
		t.Fatal("принят неизвестный режим")
	}
}

func TestCrowdBansSubnet(t *testing.T) {
	e, f, st := newEngine(t, "enforce")
	brute(e, "203.0.113.50", 6, t0)
	brute(e, "203.0.113.51", 6, t0.Add(time.Minute))
	if len(f.nets) != 0 {
		t.Fatal("подсеть забанена после двух адресов")
	}
	brute(e, "203.0.113.52", 6, t0.Add(2*time.Minute))
	p := netip.MustParsePrefix("203.0.113.0/24")
	if f.nets[p] != 10*time.Minute {
		t.Fatalf("третий адрес из /24 — бан подсети: %v", f.nets)
	}
	if e.IPSnapshot(netip.MustParseAddr("203.0.113.99")).Net != p.String() {
		t.Fatal("соседний адрес не видит бан подсети")
	}
	if err := e.Lift(p.String()); err != nil || len(f.nets) != 0 {
		t.Fatalf("снятие бана подсети: %v %v", err, f.nets)
	}
	bs, _ := st.Bans(t0, false, 10)
	found := false
	for _, b := range bs {
		if b.IP == p.String() && strings.Contains(b.Reason, "203.0.113.52") {
			found = true
		}
	}
	if !found {
		t.Fatalf("нет записи бана подсети: %+v", bs)
	}
}

func TestCrowdNeverCoversOwner(t *testing.T) {
	e, f, _ := newEngine(t, "enforce") // владелец 198.51.100.7
	for i := 10; i < 15; i++ {
		brute(e, "198.51.100."+itoa(i), 6, t0.Add(time.Duration(i)*time.Minute))
	}
	if len(f.nets) != 0 {
		t.Fatalf("забанена подсеть владельца: %v", f.nets)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestWeekly(t *testing.T) {
	e, _, _ := newEngine(t, "observe")
	now := time.Now()
	brute(e, "203.0.113.40", 10, now.Add(-time.Hour))
	e.Handle(event.Event{Time: now.Add(-time.Hour), Source: event.SourceWeb, Kind: event.WebHit, IP: netip.MustParseAddr("203.0.113.7"), Path: "/", Status: 200, UA: "meta-externalagent/1.1", Site: "example.com"})
	e.flush()
	txt := e.Weekly(now)
	for _, want := range []string{"наблюдение", "SSH: 10 неудачных входов с 1 адресов", "203.0.113.40 (10)", "Было бы банов: 1", "meta-externalagent 1"} {
		if !strings.Contains(txt, want) {
			t.Errorf("нет %q в отчёте:\n%s", want, txt)
		}
	}
	if got := n(1234567); got != "1 234 567" {
		t.Errorf("n: %q", got)
	}
}

func TestNextWeekly(t *testing.T) {
	// Среда → ближайший понедельник; понедельник 10:00 → следующий.
	wed := time.Date(2026, 12, 16, 12, 0, 0, 0, time.Local)
	if got := nextWeekly(wed); got.Weekday() != time.Monday || got.Day() != 21 || got.Hour() != 9 {
		t.Fatalf("среда: %v", got)
	}
	mon := time.Date(2026, 12, 21, 10, 0, 0, 0, time.Local)
	if got := nextWeekly(mon); got.Day() != 28 {
		t.Fatalf("понедельник после 9: %v", got)
	}
	early := time.Date(2026, 12, 21, 8, 0, 0, 0, time.Local)
	if got := nextWeekly(early); got.Day() != 21 {
		t.Fatalf("понедельник до 9: %v", got)
	}
}
