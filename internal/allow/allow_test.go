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

func TestSetGroup(t *testing.T) {
	l, err := New([]string{"198.51.100.7"})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.SetGroup(Main, "основной сервер", []string{"203.0.113.0/24", "192.0.2.5"}); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("203.0.113.9")
	if ok, why := l.Allowed(a); !ok || why != "основной сервер" {
		t.Fatalf("группа не добавлена: %v %q", ok, why)
	}
	if err := l.SetGroup(Main, "основной сервер", []string{"192.0.2.5"}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := l.Allowed(a); ok {
		t.Fatal("убранная сеть осталась")
	}
	if ok, _ := l.Allowed(netip.MustParseAddr("198.51.100.7")); !ok {
		t.Fatal("своя запись пропала")
	}
	if err := l.SetGroup(Main, "основной сервер", []string{"мусор"}); err == nil {
		t.Fatal("мусор принят")
	}
	if ok, _ := l.Allowed(netip.MustParseAddr("192.0.2.5")); !ok {
		t.Fatal("после ошибки список изменился")
	}
}
