// Package ban — палач: баны с истечением в nftables и нарастание сроков.
//
// Все баны живут в наборах с timeout: если агент упал, баны истекают сами.
// `aegis panic` удаляет таблицу целиком — одним вызовом nft.
package ban

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/allow"
)

// Policy — нарастание сроков: 10 мин → 1 ч → 1 сутки → неделя.
type Policy struct {
	Steps  []time.Duration
	Memory time.Duration // сколько помнить прошлые баны для нарастания
}

func DefaultPolicy() Policy {
	return Policy{Steps: []time.Duration{10 * time.Minute, time.Hour, 24 * time.Hour, 7 * 24 * time.Hour}, Memory: 30 * 24 * time.Hour}
}

// Next — срок бана, если за Memory уже было prev банов.
func (p Policy) Next(prev int) time.Duration {
	if len(p.Steps) == 0 {
		return time.Hour
	}
	if prev >= len(p.Steps) {
		prev = len(p.Steps) - 1
	}
	if prev < 0 {
		prev = 0
	}
	return p.Steps[prev]
}

// Firewall — то, что умеет ставить и снимать баны.
type Firewall interface {
	Setup(allow []netip.Prefix) error
	Ban(ip netip.Addr, ttl time.Duration) error
	Unban(ip netip.Addr) error
	BanNet(p netip.Prefix, ttl time.Duration) error
	UnbanNet(p netip.Prefix) error
	Teardown() error
}

// MinBits — уже не банить: /24 для IPv4, /48 для IPv6. Шире — это уже
// чужие провайдеры целиком (как и в SSO: /7 одной опечаткой закрыла бы
// пол-интернета).
func MinBits(p netip.Prefix) int {
	if p.Addr().Is4() {
		return 24
	}
	return 48
}

// ErrAllowed — попытка забанить адрес из белого списка.
var ErrAllowed = errors.New("адрес в белом списке, бан запрещён")

// Banner решает, ставить ли бан на самом деле.
type Banner struct {
	Enforce func() bool // false — режим наблюдения: баны только записываются
	FW      Firewall    // nil — без фаервола
	Allow   *allow.List // последний рубеж: белый список
	Paused  func() bool // true после `aegis panic`
}

// Ban ставит бан. applied=false — бан только записан (наблюдение или пауза).
func (b *Banner) Ban(ip netip.Addr, ttl time.Duration) (applied bool, err error) {
	if ok, why := b.Allow.Allowed(ip); ok {
		return false, fmt.Errorf("%w (%s)", ErrAllowed, why)
	}
	if b.Enforce == nil || !b.Enforce() || b.FW == nil || (b.Paused != nil && b.Paused()) {
		return false, nil
	}
	if err := b.FW.Ban(ip, ttl); err != nil {
		return false, err
	}
	return true, nil
}

// BanNet — бан подсети. Не шире MinBits и ни в коем случае не поверх
// белого списка: подсеть, задевающая хоть один свой адрес, не банится.
func (b *Banner) BanNet(p netip.Prefix, ttl time.Duration) (bool, error) {
	p = p.Masked()
	if p.Bits() < MinBits(p) {
		return false, fmt.Errorf("подсеть %s слишком широкая: не шире /%d", p, MinBits(p))
	}
	for _, a := range b.Allow.Prefixes() {
		if a.Overlaps(p) {
			return false, fmt.Errorf("%w: %s задевает %s", ErrAllowed, p, a)
		}
	}
	if b.Enforce == nil || !b.Enforce() || b.FW == nil || (b.Paused != nil && b.Paused()) {
		return false, nil
	}
	if err := b.FW.BanNet(p, ttl); err != nil {
		return false, err
	}
	return true, nil
}

// UnbanNet снимает бан подсети.
func (b *Banner) UnbanNet(p netip.Prefix) error {
	if b.FW == nil {
		return nil
	}
	return b.FW.UnbanNet(p.Masked())
}

// Unban снимает бан, если фаервол есть.
func (b *Banner) Unban(ip netip.Addr) error {
	if b.FW == nil {
		return nil
	}
	return b.FW.Unban(ip)
}

// Runner выполняет nft со скриптом на stdin; подменяется в тестах.
type Runner func(script string) error

// NFT — палач на nftables: своя таблица inet aegis, ничего чужого не трогает.
type NFT struct {
	Table string
	Run   Runner
}

func NewNFT() *NFT { return &NFT{Table: "aegis", Run: runNFT} }

func runNFT(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}

// Setup пересоздаёт таблицу. Приоритет -5 — раньше firewalld (0+10),
// при этом правила только отбрасывают (drop) или пропускают дальше
// (return): чужие разрешения и запреты не трогаем.
func (n *NFT) Setup(allowed []netip.Prefix) error {
	var a4, a6 []string
	for _, p := range Merge(allowed) {
		if p.Addr().Is4() {
			a4 = append(a4, p.String())
		} else {
			a6 = append(a6, p.String())
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\n", n.Table, n.Table)
	fmt.Fprintf(&b, "table inet %s {\n", n.Table)
	fmt.Fprintf(&b, "\tset allow4 { type ipv4_addr; flags interval;%s }\n", elems(a4))
	fmt.Fprintf(&b, "\tset allow6 { type ipv6_addr; flags interval;%s }\n", elems(a6))
	b.WriteString("\tset ban4 { type ipv4_addr; flags timeout; }\n")
	b.WriteString("\tset ban6 { type ipv6_addr; flags timeout; }\n")
	b.WriteString("\tset net4 { type ipv4_addr; flags interval, timeout; }\n")
	b.WriteString("\tset net6 { type ipv6_addr; flags interval, timeout; }\n")
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority -5; policy accept;\n")
	b.WriteString("\t\tip saddr @allow4 return\n\t\tip6 saddr @allow6 return\n")
	b.WriteString("\t\tip saddr @ban4 counter drop\n\t\tip6 saddr @ban6 counter drop\n")
	b.WriteString("\t\tip saddr @net4 counter drop\n\t\tip6 saddr @net6 counter drop\n\t}\n}\n")
	return n.Run(b.String())
}

func elems(xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	return " elements = { " + strings.Join(xs, ", ") + " };"
}

func (n *NFT) set(ip netip.Addr) string {
	if ip.Is4() {
		return "ban4"
	}
	return "ban6"
}

// Ban добавляет адрес с таймаутом; повторный бан продлевает срок
// (add → delete → add в одной транзакции nft).
func (n *NFT) Ban(ip netip.Addr, ttl time.Duration) error {
	ip = ip.Unmap()
	s := n.set(ip)
	sec := int(ttl.Seconds())
	if sec < 1 {
		sec = 1
	}
	script := fmt.Sprintf("add element inet %[1]s %[2]s { %[3]s timeout %[4]ds }\n"+
		"delete element inet %[1]s %[2]s { %[3]s }\n"+
		"add element inet %[1]s %[2]s { %[3]s timeout %[4]ds }\n", n.Table, s, ip, sec)
	return n.Run(script)
}

func (n *NFT) Unban(ip netip.Addr) error {
	ip = ip.Unmap()
	s := n.set(ip)
	// add перед delete — чтобы снятие отсутствующего бана не было ошибкой.
	return n.Run(fmt.Sprintf("add element inet %[1]s %[2]s { %[3]s timeout 1s }\ndelete element inet %[1]s %[2]s { %[3]s }\n", n.Table, s, ip))
}

func netSet(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "net4"
	}
	return "net6"
}

// BanNet — подсеть в интервальный набор с таймаутом; повтор продлевает.
func (n *NFT) BanNet(p netip.Prefix, ttl time.Duration) error {
	p = p.Masked()
	sec := int(ttl.Seconds())
	if sec < 1 {
		sec = 1
	}
	return n.Run(fmt.Sprintf("add element inet %[1]s %[2]s { %[3]s timeout %[4]ds }\n"+
		"delete element inet %[1]s %[2]s { %[3]s }\n"+
		"add element inet %[1]s %[2]s { %[3]s timeout %[4]ds }\n", n.Table, netSet(p), p, sec))
}

func (n *NFT) UnbanNet(p netip.Prefix) error {
	p = p.Masked()
	return n.Run(fmt.Sprintf("add element inet %[1]s %[2]s { %[3]s timeout 1s }\ndelete element inet %[1]s %[2]s { %[3]s }\n", n.Table, netSet(p), p))
}

// Teardown удаляет таблицу целиком: все баны Aegis исчезают разом.
func (n *NFT) Teardown() error {
	return n.Run(fmt.Sprintf("add table inet %[1]s\ndelete table inet %[1]s\n", n.Table))
}

// Merge убирает сети, вложенные в другие: nft не любит пересекающиеся
// интервалы в одном наборе.
func Merge(ps []netip.Prefix) []netip.Prefix {
	ps = append([]netip.Prefix(nil), ps...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].Bits() < ps[j].Bits() })
	var out []netip.Prefix
next:
	for _, p := range ps {
		p = p.Masked()
		for _, q := range out {
			if q.Contains(p.Addr()) && q.Bits() <= p.Bits() {
				continue next
			}
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr().Less(out[j].Addr()) })
	return out
}
