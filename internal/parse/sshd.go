// Package parse разбирает строки логов в события.
package parse

import (
	"net/netip"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/event"
)

// SSHD разбирает сообщение sshd (без префикса syslog) в событие.
// ok=false — строка нам не интересна.
//
// Счётчик ssh_fail намеренно совпадает с `grep -c 'Failed password'`
// по журналу: так цифры панели сверяются с journald один к одному.
func SSHD(t time.Time, msg string) (event.Event, bool) {
	ev := event.Event{Time: t, Source: event.SourceSSH}
	var rest string
	switch {
	case cut(msg, "Failed password for invalid user ", &rest):
		ev.Kind, ev.Method = event.SSHFail, "password"
		ev.User, rest = userFrom(rest)
		ev.User = "?" + ev.User // «?» — такого пользователя нет
	case cut(msg, "Failed password for ", &rest):
		ev.Kind, ev.Method = event.SSHFail, "password"
		ev.User, rest = userFrom(rest)
	case cut(msg, "Invalid user ", &rest):
		ev.Kind = event.SSHInvalidUser
		ev.User, rest = userFrom(rest)
	case cut(msg, "Accepted ", &rest):
		// Accepted publickey for root from 192.0.2.1 port 22 ssh2: ...
		m, r, ok := strings.Cut(rest, " for ")
		if !ok {
			return ev, false
		}
		ev.Kind, ev.Method = event.SSHAccepted, m
		ev.User, rest = userFrom(r)
		if i := strings.Index(rest, " SHA256:"); i >= 0 {
			ev.Key = strings.Fields(rest[i+1:])[0]
		}
	case strings.HasSuffix(msg, "[preauth]") || strings.HasPrefix(msg, "Unable to negotiate with ") ||
		strings.HasPrefix(msg, "banner exchange: Connection from "):
		// Обрыв до входа: сканеры портов, перебор ключей, старые клиенты.
		// Берём только первую строку на соединение — «Connection closed by»
		// / «Disconnected from» / «Unable to negotiate» / «banner exchange».
		if !(strings.HasPrefix(msg, "Connection closed by ") || strings.HasPrefix(msg, "Disconnected from ") ||
			strings.HasPrefix(msg, "Unable to negotiate with ") || strings.HasPrefix(msg, "banner exchange: ") ||
			strings.HasPrefix(msg, "Connection reset by ")) {
			return ev, false
		}
		ev.Kind = event.SSHPreauth
		rest = msg
	default:
		return ev, false
	}
	ip, ok := firstIP(rest)
	if !ok {
		return ev, false
	}
	ev.IP = ip
	return ev, true
}

func cut(s, prefix string, rest *string) bool {
	if strings.HasPrefix(s, prefix) {
		*rest = s[len(prefix):]
		return true
	}
	return false
}

// userFrom: «admin from 192.0.2.1 port …» → «admin», «from 192.0.2.1 port …».
// Имя пользователя может содержать пробелы, поэтому режем по последнему « from ».
func userFrom(s string) (string, string) {
	i := strings.LastIndex(s, " from ")
	if i < 0 {
		return "", s
	}
	return s[:i], s[i+1:]
}

// firstIP — первое слово, которое разбирается как IP-адрес.
func firstIP(s string) (netip.Addr, bool) {
	for _, f := range strings.Fields(s) {
		f = strings.TrimRight(f, ":,")
		if a, err := netip.ParseAddr(f); err == nil {
			return a.Unmap(), true
		}
	}
	return netip.Addr{}, false
}
