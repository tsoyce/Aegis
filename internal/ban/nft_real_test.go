package ban

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Синтаксис скриптов проверяется настоящим nft в режиме -c (без применения),
// если он есть на машине. AEGIS_NFT_CHECK=0 — пропустить.
func TestNFTSyntax(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil || os.Getenv("AEGIS_NFT_CHECK") == "0" {
		t.Skip("нет nft")
	}
	check := func(s string) error {
		c := exec.Command("nft", "-c", "-f", "-")
		c.Stdin = strings.NewReader(s)
		out, err := c.CombinedOutput()
		if err != nil {
			if strings.Contains(string(out), "Operation not permitted") {
				t.Skip("nft -c требует CAP_NET_ADMIN")
			}
			t.Fatalf("%v: %s\n%s", err, out, s)
		}
		return nil
	}
	var setup string
	n := &NFT{Table: "aegis_test", Run: func(s string) error { setup = s; return nil }}
	n.Setup([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")}, Bans{
		IPs:  map[netip.Addr]time.Duration{netip.MustParseAddr("192.0.2.77"): time.Hour, netip.MustParseAddr("2001:db9::7"): time.Hour},
		Nets: map[netip.Prefix]time.Duration{netip.MustParsePrefix("192.0.2.0/24"): time.Hour, netip.MustParsePrefix("192.0.2.128/25"): time.Hour}})
	check(setup)
	n.Run = func(s string) error { return check(setup + s) }
	n.Ban(netip.MustParseAddr("192.0.2.1"), 600e9)
	n.Ban(netip.MustParseAddr("2001:db8:1::1"), 600e9)
	n.Unban(netip.MustParseAddr("192.0.2.1"))
	n.BanNet(netip.MustParsePrefix("203.0.113.0/24"), 600e9)
	n.BanNet(netip.MustParsePrefix("2001:db8:2::/48"), 600e9)
	n.UnbanNet(netip.MustParsePrefix("203.0.113.0/24"))
	n.Run = check
	n.Teardown()
}

// v0.8.3: сверка с настоящим ядром: сброс правил, снятый бан и пропавшее
// правило видны, повторный бан продлевает срок. Нужен CAP_NET_ADMIN; пишет в
// отдельное сетевое пространство имён, фаервол машины не трогает.
func TestNFTMissingReal(t *testing.T) {
	if os.Getenv("AEGIS_NFT_NETNS") == "" {
		c := exec.Command("unshare", "-n", os.Args[0], "-test.run", "^TestNFTMissingReal$", "-test.v")
		c.Env = append(os.Environ(), "AEGIS_NFT_NETNS=1")
		out, err := c.CombinedOutput()
		if strings.Contains(string(out), "Operation not permitted") || strings.Contains(string(out), "executable file not found") || strings.Contains(string(out), "нет nft") {
			t.Skip("нет прав на отдельную сеть")
		}
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("нет nft")
	}
	n := NewNFT()
	nft := func(a ...string) string {
		t.Helper()
		out, err := exec.Command("nft", a...).CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %v %s", a, err, out)
		}
		return string(out)
	}
	bans := Bans{IPs: map[netip.Addr]time.Duration{}, Nets: map[netip.Prefix]time.Duration{
		netip.MustParsePrefix("203.0.113.0/24"):   time.Hour,
		netip.MustParsePrefix("203.0.113.128/25"): time.Hour, // вложенная: nft её не примет
		netip.MustParsePrefix("2001:db8:7::/48"):  time.Hour,
	}}
	for i := 0; i < 3000; i++ {
		bans.IPs[netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)})] = time.Hour
	}
	bans.IPs[netip.MustParseAddr("2001:db8::1:0:5")] = time.Hour
	want := func(sub string) {
		t.Helper()
		why, err := n.Missing(bans)
		if err != nil || sub == "" && why != "" || !strings.Contains(why, sub) {
			t.Fatalf("сверка: %q %v, ждали %q", why, err, sub)
		}
	}
	setup := func() {
		t.Helper()
		if err := n.Setup([]netip.Prefix{netip.MustParsePrefix("198.51.100.7/32")}, bans); err != nil {
			t.Fatal(err)
		}
		want("")
	}
	want("нет")
	setup()
	nft("flush", "ruleset")
	want("таблицы inet aegis нет")
	setup()
	nft("delete", "element", "inet", "aegis", "ban4", "{ 192.0.1.1 }")
	want("не хватает банов: 1 из")
	setup()
	nft("flush", "chain", "inet", "aegis", "input")
	want("цепочке input нет правила")
	setup()
	nft("flush", "chain", "inet", "aegis", "forward")
	want("цепочке forward нет правила")
	setup()
	nft("delete", "chain", "inet", "aegis", "forward")
	want("нет цепочки forward")
	n.Forward = false
	setup() // выключено в конфиге — и не ждём её
	n.Forward = true
	setup()
	ip := netip.MustParseAddr("192.0.1.1")
	if err := n.Ban(ip, 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	if out := nft("get", "element", "inet", "aegis", "ban4", "{ 192.0.1.1 }"); !strings.Contains(out, "timeout 2d") {
		t.Fatalf("повторный бан не продлил срок: %s", out)
	}
	want("")
}
