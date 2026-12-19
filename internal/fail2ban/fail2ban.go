// Package fail2ban — v0.6.1: Aegis уживается с fail2ban, а не спорит с ним.
//
// Aegis не трогает правила и настройки fail2ban. Он только:
//   - читает состояние тюрем (`fail2ban-client status`) для панели и моста;
//   - по желанию берёт адреса из ignoreip в белый список: кому верит
//     fail2ban, того не забанит и Aegis.
package fail2ban

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/allow"
)

// Client — путь к fail2ban-client; подменяется в тестах.
var Client = "fail2ban-client"

// ErrAbsent — fail2ban на сервере нет.
var ErrAbsent = errors.New("fail2ban не установлен")

type Jail struct {
	Name        string
	Failed      int
	Banned      int
	TotalBanned int
}

// Run — вызов клиента; подменяется в тестах.
var Run = func(ctx context.Context, args ...string) (string, error) {
	p, err := exec.LookPath(Client)
	if err != nil {
		return "", ErrAbsent
	}
	out, err := exec.CommandContext(ctx, p, args...).Output()
	return string(out), err
}

var (
	jailList = regexp.MustCompile(`(?m)Jail list:\s*(.*)$`)
	field    = func(name string) *regexp.Regexp {
		return regexp.MustCompile(`(?m)` + regexp.QuoteMeta(name) + `:\s*(\d+)`)
	}
	reFailed      = field("Currently failed")
	reBanned      = field("Currently banned")
	reTotalBanned = field("Total banned")
)

// Status — тюрьмы и их счётчики. Только чтение, не дольше 5 секунд всего.
func Status(ctx context.Context) ([]Jail, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := Run(ctx, "status")
	if err != nil {
		return nil, err
	}
	m := jailList.FindStringSubmatch(out)
	if m == nil {
		return nil, nil
	}
	var jails []Jail
	for _, name := range strings.Split(m[1], ",") {
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name, " \t/") {
			continue
		}
		j := Jail{Name: name}
		if out, err := Run(ctx, "status", name); err == nil {
			j.Failed, j.Banned, j.TotalBanned = num(reFailed, out), num(reBanned, out), num(reTotalBanned, out)
		}
		jails = append(jails, j)
		if len(jails) == 20 {
			break
		}
	}
	return jails, nil
}

func num(re *regexp.Regexp, s string) int {
	if m := re.FindStringSubmatch(s); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// Dir — каталог настроек fail2ban; подменяется в тестах.
var Dir = "/etc/fail2ban"

// IgnoreIPs — адреса и сети из ignoreip всех файлов настроек fail2ban
// (jail.conf, jail.local, jail.d/*.conf|*.local). Имена хостов и
// подстановки %(…)s пропускаются: Aegis верит только явным адресам.
func IgnoreIPs() []string {
	files := []string{filepath.Join(Dir, "jail.conf"), filepath.Join(Dir, "jail.local")}
	for _, pat := range []string{"jail.d/*.conf", "jail.d/*.local"} {
		m, _ := filepath.Glob(filepath.Join(Dir, pat))
		sort.Strings(m)
		files = append(files, m...)
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range files {
		for _, v := range ignoreFrom(f) {
			p, err := allow.ParsePrefix(v)
			if err != nil {
				continue
			}
			// Шире /8 (IPv6 — /16) не верим даже fail2ban: это опечатка, а не доверие.
			if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
				continue
			}
			if k := p.String(); !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	return out
}

// ignoreFrom — значения ignoreip одного файла, с продолжениями строк.
func ignoreFrom(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		cont := line[0] == ' ' || line[0] == '\t'
		if cont && in {
			out = append(out, tokens(line)...)
			continue
		}
		in = false
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "ignoreip" {
			continue
		}
		in = true
		out = append(out, tokens(v)...)
	}
	return out
}

func tokens(s string) []string {
	var out []string
	for _, t := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' }) {
		if !strings.Contains(t, "%(") {
			out = append(out, t)
		}
	}
	return out
}
