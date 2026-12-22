package ban

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/allow"
)

type rec struct{ scripts []string }

func on() bool  { return true }
func off() bool { return false }

func (r *rec) run(s string) error { r.scripts = append(r.scripts, s); return nil }

func TestPolicy(t *testing.T) {
	p := DefaultPolicy()
	want := []time.Duration{10 * time.Minute, time.Hour, 24 * time.Hour, 168 * time.Hour, 168 * time.Hour}
	for i, w := range want {
		if got := p.Next(i); got != w {
			t.Errorf("бан №%d: %v, ждали %v", i+1, got, w)
		}
	}
}

func TestOwnerNeverBanned(t *testing.T) {
	al, _ := allow.New([]string{"198.51.100.7", "2001:db8:1::/48"})
	r := &rec{}
	b := &Banner{Enforce: on, FW: &NFT{Table: "aegis", Run: r.run}, Allow: al}
	for _, s := range []string{"198.51.100.7", "2001:db8:1::5", "127.0.0.1", "::ffff:198.51.100.7"} {
		ok, err := b.Ban(netip.MustParseAddr(s), time.Hour)
		if ok || !errors.Is(err, ErrAllowed) {
			t.Errorf("%s: забанен (ok=%v err=%v)", s, ok, err)
		}
	}
	if len(r.scripts) != 0 {
		t.Fatalf("nft вызван для белого списка: %q", r.scripts)
	}
}

func TestObserveModeDoesNotTouchFirewall(t *testing.T) {
	al, _ := allow.New(nil)
	r := &rec{}
	b := &Banner{Enforce: off, FW: &NFT{Table: "aegis", Run: r.run}, Allow: al}
	ok, err := b.Ban(netip.MustParseAddr("192.0.2.1"), time.Hour)
	if ok || err != nil || len(r.scripts) != 0 {
		t.Fatalf("наблюдение тронуло фаервол: ok=%v err=%v %q", ok, err, r.scripts)
	}
	paused := true
	b = &Banner{Enforce: on, FW: &NFT{Table: "aegis", Run: r.run}, Allow: al, Paused: func() bool { return paused }}
	if ok, _ := b.Ban(netip.MustParseAddr("192.0.2.1"), time.Hour); ok || len(r.scripts) != 0 {
		t.Fatal("после panic бан всё равно поставлен")
	}
	paused = false
	if ok, _ := b.Ban(netip.MustParseAddr("192.0.2.1"), time.Hour); !ok || len(r.scripts) != 1 {
		t.Fatal("в боевом режиме бан не поставлен")
	}
	if !strings.Contains(r.scripts[0], "ban4 { 192.0.2.1 timeout 3600s }") {
		t.Fatalf("скрипт: %s", r.scripts[0])
	}
}

func TestSetupScript(t *testing.T) {
	r := &rec{}
	n := &NFT{Table: "aegis", Run: r.run}
	if err := n.Setup([]netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("100.70.1.1/32"),
		netip.MustParsePrefix("2001:db8::/32"),
	}, Bans{}); err != nil {
		t.Fatal(err)
	}
	s := r.scripts[0]
	for _, want := range []string{"delete table inet aegis", "elements = { 100.64.0.0/10 }", "elements = { 2001:db8::/32 }",
		"flags timeout", "priority -5; policy accept", "ip saddr @allow4 return", "ip saddr @ban4 counter drop"} {
		if !strings.Contains(s, want) {
			t.Errorf("в скрипте нет %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "accept\n") && strings.Count(s, "accept") > 1 {
		t.Error("таблица Aegis не должна ничего явно разрешать")
	}
	n.Teardown()
	if !strings.Contains(r.scripts[1], "delete table inet aegis") {
		t.Fatal("panic не удаляет таблицу")
	}
}

func TestBanNet(t *testing.T) {
	al, _ := allow.New([]string{"198.51.100.7"})
	r := &rec{}
	b := &Banner{Enforce: on, FW: &NFT{Table: "aegis", Run: r.run}, Allow: al}
	if _, err := b.BanNet(netip.MustParsePrefix("203.0.0.0/16"), time.Hour); err == nil {
		t.Fatal("принята слишком широкая подсеть")
	}
	if _, err := b.BanNet(netip.MustParsePrefix("198.51.100.0/24"), time.Hour); !errors.Is(err, ErrAllowed) {
		t.Fatalf("подсеть со своим адресом: %v", err)
	}
	if ok, err := b.BanNet(netip.MustParsePrefix("203.0.113.9/24"), time.Hour); !ok || err != nil {
		t.Fatalf("обычная /24: %v %v", ok, err)
	}
	if len(r.scripts) != 1 || !strings.Contains(r.scripts[0], "net4 { 203.0.113.0/24 timeout 3600s }") {
		t.Fatalf("скрипт: %q", r.scripts)
	}
}

// v0.8.4: баны закрывают контейнеры; ядро без conntrack не оставляет без
// защиты сам сервер.
func TestForwardChain(t *testing.T) {
	r := &rec{}
	n := NewNFT()
	n.Run = r.run
	bans := Bans{IPs: map[netip.Addr]time.Duration{netip.MustParseAddr("192.0.2.1"): time.Hour}}
	if err := n.Setup(nil, bans); err != nil || n.ForwardErr() != "" {
		t.Fatal(err, n.ForwardErr())
	}
	for _, want := range []string{"hook forward priority -5; policy accept", "ct direction original ip saddr @ban4 counter drop", "ct direction original ip6 saddr @net6 counter drop"} {
		if !strings.Contains(r.scripts[0], want) {
			t.Errorf("нет %q:\n%s", want, r.scripts[0])
		}
	}
	if f := r.scripts[0][strings.Index(r.scripts[0], "chain forward"):]; strings.Index(f, "@allow4 return") > strings.Index(f, "drop") || !strings.Contains(f, "@allow4 return") {
		t.Error("белый список в forward не первый")
	}
	old := true
	var last string
	n.Run = func(s string) error {
		if old && strings.Contains(s, "ct direction") {
			return errors.New("ct не поддерживается")
		}
		last = s
		return nil
	}
	if err := n.Setup(nil, bans); err != nil || !strings.Contains(n.ForwardErr(), "ct не") || !strings.Contains(last, "192.0.2.1 timeout") {
		t.Fatalf("%v %q\n%s", err, n.ForwardErr(), last)
	}
	n.List = func(string) (string, error) { return strings.Replace(last, "timeout 3600s", "timeout 1h", 1), nil }
	if why, _ := n.Missing(bans); strings.Contains(why, "forward") {
		t.Fatalf("сверка требует цепочку, которой ядро не умеет: %q", why)
	}
	old = false
	if n.Setup(nil, bans); n.ForwardErr() != "" {
		t.Fatal("ошибка не снялась")
	}
}
