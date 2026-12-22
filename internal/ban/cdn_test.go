package ban

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/tsoyce/aegis/internal/allow"
)

func TestCDNNetNeverBanned(t *testing.T) {
	al, _ := allow.New(nil)
	r := &rec{}
	b := &Banner{Enforce: on, FW: &NFT{Table: "aegis", Run: r.run}, Allow: al}
	for _, s := range DefaultCDN {
		p := netip.MustParsePrefix(s)
		if p != p.Masked() {
			t.Errorf("%s: сеть записана неточно", s)
		}
		b.CDN = append(b.CDN, p)
	}
	if _, err := b.BanNet(netip.MustParsePrefix("104.16.5.0/24"), time.Hour); !errors.Is(err, ErrCDN) || len(r.scripts) != 0 {
		t.Fatalf("подсеть CDN: %v %q", err, r.scripts)
	}
	if !b.InCDN(netip.MustParseAddr("::ffff:104.16.5.9")) || b.InCDN(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("InCDN")
	}
}
