// Package ban — палач: баны с истечением в nftables и нарастание сроков.
//
// Все баны живут в наборах с timeout: если агент упал, баны истекают сами.
// `aegis panic` удаляет таблицу целиком — одним вызовом nft.
package ban

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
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
	// Setup пересоздаёт таблицу сразу с действующими банами: одной
	// транзакцией, без мгновения, когда баны сняты (v0.8.3).
	Setup(allow []netip.Prefix, bans Bans) error
	// Missing сверяет настоящую таблицу с тем, что должно в ней быть.
	// "" — всё на месте; ошибка — проверить не удалось.
	Missing(bans Bans) (string, error)
	Ban(ip netip.Addr, ttl time.Duration) error
	Unban(ip netip.Addr) error
	BanNet(p netip.Prefix, ttl time.Duration) error
	UnbanNet(p netip.Prefix) error
	Teardown() error
}

// Bans — действующие баны и сколько им осталось.
type Bans struct {
	IPs  map[netip.Addr]time.Duration
	Nets map[netip.Prefix]time.Duration
}

// Len — сколько банов всего.
func (b Bans) Len() int { return len(b.IPs) + len(b.Nets) }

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
	CDN     []netip.Prefix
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
	if err := b.NetError(p); err != nil {
		return false, err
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

func fmtWide(p netip.Prefix) error {
	return fmt.Errorf("подсеть %s слишком широкая: не шире /%d", p, MinBits(p))
}

func fmtAllowed(p, a netip.Prefix) error {
	return fmt.Errorf("%w: %s задевает %s", ErrAllowed, p, a)
}

// Runner выполняет nft со скриптом на stdin; подменяется в тестах.
type Runner func(script string) error

// NFT — палач на nftables: своя таблица inet aegis, ничего чужого не трогает.
type NFT struct {
	Table string
	// Forward — v0.8.4: отбрасывать забаненных и на пути к контейнерам.
	// Порты Docker идут мимо input: бан адреса их не закрывал.
	Forward bool
	dropped int64  // v0.9: пакетов отброшено с последней пересборки таблицы
	fwdErr  string // эту цепочку ядро не приняло; остальная таблица стоит
	Run     Runner
	List    func(table string) (string, error) // текст `nft list table`
}

func NewNFT() *NFT { return &NFT{Table: "aegis", Forward: true, Run: runNFT, List: listNFT} }

// nftTimeout — зависший nft не должен остановить стража.
const nftTimeout = 10 * time.Second

// errNoTable — таблицы нет вовсе.
var errNoTable = errors.New("таблицы нет")

func listNFT(table string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "list", "table", "inet", table)
	cmd.Env = append(os.Environ(), "LC_ALL=C") // по тексту ошибки узнаём «таблицы нет»
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		if strings.Contains(errOut.String(), "No such file or directory") {
			return "", errNoTable
		}
		return "", fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(errOut.String()))
	}
	return out.String(), nil
}

func runNFT(script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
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
func (n *NFT) Setup(allowed []netip.Prefix, bans Bans) error {
	if n.Forward {
		err := n.setup(allowed, bans, true)
		if err == nil {
			n.fwdErr = ""
			return nil
		}
		// Без conntrack правило не поставить. Защита самого сервера важнее:
		// таблица — без этой цепочки, а причина — в панели.
		if err2 := n.setup(allowed, bans, false); err2 != nil {
			return err2
		}
		n.fwdErr = err.Error()
		return nil
	}
	n.fwdErr = ""
	return n.setup(allowed, bans, false)
}

// ForwardErr — почему баны не действуют на контейнеры ("" — действуют или
// выключены в конфиге). Как и Setup, под замком зовущего.
func (n *NFT) ForwardErr() string { return n.fwdErr }

// Dropped — сколько пакетов отбросили правила: видно, что баны работают.
func (n *NFT) Dropped() int64 { return n.dropped }

func (n *NFT) setup(allowed []netip.Prefix, bans Bans, forward bool) error {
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
	b.WriteString("\t\tip saddr @net4 counter drop\n\t\tip6 saddr @net6 counter drop\n\t}\n")
	if forward {
		// Только соединения, начатые снаружи: ответы на запросы самих
		// контейнеров и клиентов VPN к такому адресу не теряются — ровно
		// то, что обещает бан: «не пускать к нам».
		b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority -5; policy accept;\n")
		b.WriteString("\t\tip saddr @allow4 return\n\t\tip6 saddr @allow6 return\n")
		for _, x := range []string{"ip saddr @ban4", "ip6 saddr @ban6", "ip saddr @net4", "ip6 saddr @net6"} {
			b.WriteString("\t\tct direction original " + x + " counter drop\n")
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	var i4, i6 []string
	for ip, ttl := range bans.IPs {
		el := fmt.Sprintf("%s timeout %ds", ip, seconds(ttl))
		if ip.Is4() {
			i4 = append(i4, el)
		} else {
			i6 = append(i6, el)
		}
	}
	var ps []netip.Prefix
	for p := range bans.Nets {
		ps = append(ps, p)
	}
	var n4, n6 []string
	for _, p := range Merge(ps) { // вложенные интервалы nft не примет
		el := fmt.Sprintf("%s timeout %ds", p, seconds(bans.Nets[p]))
		if p.Addr().Is4() {
			n4 = append(n4, el)
		} else {
			n6 = append(n6, el)
		}
	}
	for _, s := range []struct {
		name string
		els  []string
	}{{"ban4", i4}, {"ban6", i6}, {"net4", n4}, {"net6", n6}} {
		if len(s.els) > 0 {
			sort.Strings(s.els)
			fmt.Fprintf(&b, "add element inet %s %s { %s }\n", n.Table, s.name, strings.Join(s.els, ", "))
		}
	}
	return n.Run(b.String())
}

func seconds(d time.Duration) int { return max(1, int(d.Seconds())) }

// Missing — v0.8.3: на месте ли таблица, цепочка, правила и баны. Правила
// мог сбросить кто угодно: `nft flush ruleset`, перезапуск nftables или
// другого фаервола, — а панель продолжала бы показывать «защита включена».
func (n *NFT) Missing(bans Bans) (string, error) {
	out, err := n.List(n.Table)
	if errors.Is(err, errNoTable) {
		return "таблицы inet " + n.Table + " нет", nil
	}
	if err != nil {
		return "", err
	}
	if strings.Contains(out, "flags dormant") {
		return "таблица выключена (dormant)", nil
	}
	chains := []string{"input"}
	if n.Forward && n.fwdErr == "" {
		chains = append(chains, "forward")
	}
	for _, c := range chains {
		if !strings.Contains(out, "hook "+c) {
			return "нет цепочки " + c, nil
		}
	}
	chain := ""
	have := map[string]bool{}
	rules := map[string]bool{}
	n.dropped = 0
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if f := strings.Fields(l); len(f) > 1 && f[0] == "chain" {
			chain = f[1]
			continue
		}
		if _, set, ok := strings.Cut(l, "saddr @"); ok {
			if strings.HasSuffix(l, " drop") {
				rules[chain+" "+strings.Fields(set)[0]] = true
				if _, c, ok := strings.Cut(set, "counter packets "); ok {
					k, _ := strconv.ParseInt(strings.Fields(c)[0], 10, 64)
					n.dropped += k
				}
			}
			continue
		}
		for _, w := range strings.FieldsFunc(l, func(r rune) bool { return r == ' ' || r == ',' || r == '{' || r == '}' || r == '\t' }) {
			if w[0] >= '0' && w[0] <= '9' || strings.Contains(w, ":") {
				have[w] = true
			}
		}
	}
	for _, c := range chains {
		for _, s := range []string{"ban4", "ban6", "net4", "net6"} {
			if !rules[c+" "+s] {
				return "в цепочке " + c + " нет правила для набора " + s, nil
			}
		}
	}
	lost := 0
	for ip := range bans.IPs {
		if !have[ip.String()] {
			lost++
		}
	}
	for p := range bans.Nets {
		if !have[p.String()] && !covered(p, bans.Nets) {
			lost++
		}
	}
	if lost > 0 {
		return fmt.Sprintf("не хватает банов: %d из %d", lost, bans.Len()), nil
	}
	return "", nil
}

// covered — подсеть вложена в другую забаненную: в набор она не попадает.
func covered(p netip.Prefix, in map[netip.Prefix]time.Duration) bool {
	for q := range in {
		if q != p && q.Bits() < p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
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
