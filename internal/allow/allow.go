// Package allow — белый список: адреса, которые Aegis не банит никогда.
//
// Проверка стоит в двух местах: в оценщике (не копить счёт) и в палаче
// (последний рубеж перед nft). Ошибка в одном не забанит владельца.
package allow

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// Встроенные сети: петля, частные, link-local, CGNAT (на нём живут VPN
// вроде WireGuard/Tailscale), документационные сети не включены.
var builtin = []string{
	"127.0.0.0/8", "::1/128",
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
	"100.64.0.0/10",
	"169.254.0.0/16", "fe80::/10", "fc00::/7",
}

type List struct {
	mu  sync.RWMutex
	pfx []entry
}

// Source — откуда запись (v0.8.4): убрать из панели можно только своё.
type Source string

const (
	Builtin  Source = "builtin"  // встроенные сети
	Server   Source = "server"   // адреса самого сервера
	Config   Source = "config"   // aegis.toml
	Panel    Source = "panel"    // панель или `aegis allow`
	Fail2ban Source = "fail2ban" // ignoreip fail2ban
	Main     Source = "main"     // общий список основного сервера
)

type entry struct {
	p    netip.Prefix
	note string
	src  Source
}

// Entry — запись списка для показа.
type Entry struct {
	Prefix netip.Prefix
	Note   string
	Source Source
}

// New собирает список из встроенных сетей, адресов самого сервера и cidrs.
// Неверная запись — ошибка: лучше не запуститься, чем молча не защитить.
func New(cidrs []string) (*List, error) {
	l := &List{}
	for _, c := range builtin {
		l.pfx = append(l.pfx, entry{netip.MustParsePrefix(c), "встроено", Builtin})
	}
	for _, a := range localAddrs() {
		l.pfx = append(l.pfx, entry{netip.PrefixFrom(a, a.BitLen()), "адрес сервера", Server})
	}
	for _, c := range cidrs {
		if err := l.Add(c, "конфиг", Config); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// Add добавляет адрес или сеть; та же запись из того же места заменяется.
func (l *List) Add(s, note string, src Source) error {
	p, err := ParsePrefix(s)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, e := range l.pfx {
		if e.p == p && e.src == src {
			l.pfx[i].note = note
			return nil
		}
	}
	l.pfx = append(l.pfx, entry{p, note, src})
	return nil
}

// Remove убирает запись, сделанную в этом источнике. false — такой нет.
func (l *List) Remove(p netip.Prefix, src Source) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, e := range l.pfx {
		if e.p == p && e.src == src {
			l.pfx = append(l.pfx[:i:i], l.pfx[i+1:]...)
			return true
		}
	}
	return false
}

// Entries — список с источниками.
func (l *List) Entries() []Entry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]Entry, len(l.pfx))
	for i, e := range l.pfx {
		out[i] = Entry{e.p, e.note, e.src}
	}
	return out
}

// ParseNarrow — ParsePrefix для записей, которые делает человек на ходу: не
// шире /16 (IPv6 — /32), чтобы опечатка не открыла сервер всему миру. В
// aegis.toml предела нет: там это осознанный выбор.
func ParseNarrow(s string) (netip.Prefix, error) {
	p, err := ParsePrefix(s)
	if err != nil {
		return p, err
	}
	if (p.Addr().Is4() && p.Bits() < 16) || (p.Addr().Is6() && p.Bits() < 32) {
		return p, fmt.Errorf("в белый список — не шире /16 (IPv6 — /32)")
	}
	return p, nil
}

// ParsePrefix понимает и «192.0.2.1», и «192.0.2.0/24».
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("белый список: %q — не адрес", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("белый список: %q — не сеть", s)
	}
	return p.Masked(), nil
}

// Allowed: адрес в белом списке, и почему.
func (l *List) Allowed(a netip.Addr) (bool, string) {
	a = a.Unmap()
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, e := range l.pfx {
		if e.p.Contains(a) {
			return true, e.note
		}
	}
	return false, ""
}

// Prefixes — копия списка для показа и для nft-набора allow.
func (l *List) Prefixes() []netip.Prefix {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]netip.Prefix, len(l.pfx))
	for i, e := range l.pfx {
		out[i] = e.p
	}
	return out
}

func localAddrs() []netip.Addr {
	var out []netip.Addr
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// SetGroup заменяет все записи источника src на cidrs (v0.8.2: белый
// список с основного сервера). Остальные записи не трогаются. Неверная
// запись — ошибка, и список остаётся прежним.
func (l *List) SetGroup(src Source, note string, cidrs []string) error {
	var add []entry
	for _, c := range cidrs {
		p, err := ParsePrefix(c)
		if err != nil {
			return err
		}
		add = append(add, entry{p, note, src})
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	keep := l.pfx[:0:0]
	for _, e := range l.pfx {
		if e.src != src {
			keep = append(keep, e)
		}
	}
	l.pfx = append(keep, add...)
	return nil
}
