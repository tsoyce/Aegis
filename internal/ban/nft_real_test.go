package ban

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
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
	n.Setup([]netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")})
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
