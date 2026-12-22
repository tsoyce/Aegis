package engine

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/bots"
	"github.com/tsoyce/aegis/internal/event"
)

func hit(e *Engine, ip, path, ua string, n int) {
	for i := 0; i < n; i++ {
		e.Handle(event.Event{Time: t0.Add(time.Duration(i) * time.Second), Source: event.SourceWeb, Kind: event.WebHit,
			IP: netip.MustParseAddr(ip), Path: path, Status: 404, UA: ua, Site: "example.com"})
	}
}

// v0.8.3: таблицу сбросили снаружи — вернуть вместе с банами и сказать.
func TestFirewallRestored(t *testing.T) {
	e, f, _ := newEngine(t, "enforce")
	ip := netip.MustParseAddr("203.0.113.1")
	brute(e, ip.String(), 6, t0)
	e.CheckFirewall()
	if s := e.Shield(); s.Err != "" || s.Restored != 0 {
		t.Fatalf("тревога на пустом месте: %+v", s)
	}
	delete(f.bans, ip)
	f.gone = true
	e.CheckFirewall()
	if _, ok := f.bans[ip]; !ok || f.gone {
		t.Fatal("таблица или бан не восстановлены")
	}
	if s := e.Shield(); s.Restored != 1 || s.Err != "" || s.Why == "" {
		t.Fatalf("%+v", s)
	}
}

// Бан в только что сброшенную таблицу не теряется до следующей сверки.
func TestBanHealsTable(t *testing.T) {
	e, f, _ := newEngine(t, "enforce")
	f.gone = true
	brute(e, "203.0.113.1", 6, t0)
	if _, ok := f.bans[netip.MustParseAddr("203.0.113.1")]; !ok {
		t.Fatal("бан потерян")
	}
}

func TestFirewallBrokenIsVisible(t *testing.T) {
	e, f, _ := newEngine(t, "enforce")
	f.gone, f.fail = true, errors.New("nft сломан")
	e.CheckFirewall()
	if s := e.Shield(); !strings.Contains(s.Err, "nft сломан") {
		t.Fatalf("поломка не видна: %+v", s)
	}
	f.fail = nil
	e.CheckFirewall()
	if s := e.Shield(); s.Err != "" || s.Restored != 1 {
		t.Fatalf("после починки: %+v", s)
	}
	// Одна неудачная проверка — ещё не тревога, две подряд — да.
	f.fail = errors.New("тайм-аут")
	e.CheckFirewall()
	if s := e.Shield(); s.Err != "" {
		t.Fatalf("тревога после одного сбоя: %+v", s)
	}
	e.CheckFirewall()
	if s := e.Shield(); s.Err == "" {
		t.Fatal("два сбоя подряд не видны")
	}
}

// Сверка не должна возвращать таблицу, которую снял человек.
func TestGuardRespectsPanicAndObserve(t *testing.T) {
	e, f, _ := newEngine(t, "enforce")
	if err := Panic(e.Cfg, f); err != nil {
		t.Fatal(err)
	}
	f.gone, f.setups = true, 0
	e.CheckFirewall()
	if f.setups != 0 {
		t.Fatal("после panic таблица вернулась")
	}
	// panic успел между проверкой и установкой: снять и только что поставленную.
	n := f.teardown
	e.fwMu.Lock()
	e.applyFW(t0)
	e.fwMu.Unlock()
	if f.teardown != n+1 {
		t.Fatal("таблица пережила panic")
	}
}

// v0.8.3: за адресом CDN — все его посетители.
func TestCDNNotBannedByWeb(t *testing.T) {
	e, f, _ := newEngine(t, "enforce")
	const cdn = "104.16.5.9"
	hit(e, cdn, "/.env", "curl/8", 10)
	if len(f.bans) != 0 || e.Spared() != 1 {
		t.Fatalf("CDN забанен по логам сайта: %v, спасено %d", f.bans, e.Spared())
	}
	// По SSH через CDN не ходят: это сам нарушитель.
	brute(e, cdn, 7, t0.Add(time.Minute))
	if _, ok := f.bans[netip.MustParseAddr(cdn)]; !ok {
		t.Fatal("перебор SSH из сети CDN не забанен")
	}
	for i := 20; i < 24; i++ {
		brute(e, "104.16.5."+itoa(i), 7, t0.Add(time.Minute))
	}
	if len(f.nets) != 0 || e.ActiveBans() != 5 {
		t.Fatalf("подсеть CDN: %v, банов %d", f.nets, e.ActiveBans())
	}
}

// v0.8.3: пока DNS не ответил, назвавшегося поисковиком не банить.
func TestSearchBotWaitsForVerdict(t *testing.T) {
	const ua = "Mozilla/5.0 (compatible; Googlebot/2.1)"
	for _, c := range []struct {
		v   bots.Verdict
		ban bool
	}{{bots.Genuine, false}, {bots.Fake, true}, {bots.Unknown, true}} {
		e, f, st := newEngine(t, "enforce")
		e.Learn.Cfg.Enabled = true
		ip := netip.MustParseAddr("203.0.113.3")
		hit(e, ip.String(), "/.env", ua, 5)
		if len(f.bans) != 0 {
			t.Fatal("забанен до ответа DNS")
		}
		e.applyVerdict(verifyResult{verifyJob{ip, bots.Identify(ua)}, c.v, ""})
		if c.v == bots.Genuine {
			e.Learn.Flush()
			if ls, _ := st.LearnLabels(t0.Add(-time.Hour), true); len(ls) != 1 || ls[0].Bad {
				t.Fatalf("метки настоящего поисковика: %+v", ls)
			}
			hit(e, ip.String(), "/.git/config", ua, 5)
		}
		if _, ok := f.bans[ip]; ok != c.ban {
			t.Fatalf("вердикт %v: бан %v", c.v, ok)
		}
	}
}

func TestLinesAlarm(t *testing.T) {
	e, _, _ := newEngine(t, "observe")
	hit(e, "203.0.113.9", "/", "Mozilla/5.0", 100)
	for i := 0; i < 19; i++ {
		e.BadLine("example.com", strings.Repeat("я", 500))
	}
	li := e.Lines()
	if li.OK != 100 || li.Bad != 19 || li.Alarm() || len([]rune(li.Line)) > 121 {
		t.Fatalf("%+v", li)
	}
	e.BadLine("example.com", "x")
	if !e.Lines().Alarm() {
		t.Fatal("20 непонятых строк из 120 — не тревога")
	}
}

// Отсрочка до ответа DNS не бесконечна: проверка, которая молчит, или
// ответ «не знаю» не дают иммунитета.
func TestSearchBotWaitIsShort(t *testing.T) {
	const ua = "Googlebot/2.1"
	e, f, _ := newEngine(t, "enforce")
	ip := netip.MustParseAddr("203.0.113.3")
	hit(e, ip.String(), "/.env", ua, 10)
	if len(f.bans) != 0 {
		t.Fatal("не подождали DNS")
	}
	e.Now = func() time.Time { return t0.Add(verdictWait) }
	hit(e, ip.String(), "/.env", ua, 1)
	if _, ok := f.bans[ip]; !ok {
		t.Fatal("молчащий DNS дал иммунитет")
	}
	// Очередь проверки полна: судить сразу по обычным правилам.
	e, f, _ = newEngine(t, "enforce")
	for len(e.verify) < cap(e.verify) {
		e.verify <- verifyJob{}
	}
	hit(e, ip.String(), "/.env", ua, 5)
	if _, ok := f.bans[ip]; !ok {
		t.Fatal("полная очередь дала иммунитет")
	}
}
