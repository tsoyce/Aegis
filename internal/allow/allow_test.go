package allow

import (
	"net/netip"
	"testing"
)

func TestAllow(t *testing.T) {
	l, err := New([]string{"198.51.100.7", "203.0.113.0/24", "2001:db8:1::/48"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"198.51.100.7", "203.0.113.200", "2001:db8:1::42", "127.0.0.1", "100.70.0.1", "10.1.2.3", "::ffff:198.51.100.7"} {
		if ok, _ := l.Allowed(netip.MustParseAddr(s)); !ok {
			t.Errorf("%s должен быть в белом списке", s)
		}
	}
	for _, s := range []string{"198.51.100.8", "192.0.2.1", "2001:db8:2::1"} {
		if ok, _ := l.Allowed(netip.MustParseAddr(s)); ok {
			t.Errorf("%s не должен быть в белом списке", s)
		}
	}
	if _, err := New([]string{"не-адрес"}); err == nil {
		t.Error("ошибка в белом списке должна останавливать запуск")
	}
}
