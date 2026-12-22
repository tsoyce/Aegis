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
	addr := fromAddr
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
		// Войти можно только под существующим именем, а в нём « from » не
		// бывает — зато хвост с меткой сертификата может содержать что угодно.
		u, r, ok := strings.Cut(r, " from ")
		if !ok {
			return ev, false
		}
		ev.User, rest = u, "from "+r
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
		rest, addr = msg, lastAddr
		// Здесь после адреса идут алгоритмы или мусор, присланные клиентом,
		// — адрес стоит сразу за началом фразы.
		if cut(msg, "Unable to negotiate with ", &rest) || cut(msg, "banner exchange: Connection from ", &rest) {
			rest, addr = "from "+rest, fromAddr
		}
	default:
		return ev, false
	}
	ip, ok := addr(rest)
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

// fromAddr — адрес сразу после «from»: «from 192.0.2.1 port 22 ssh2».
func fromAddr(s string) (netip.Addr, bool) {
	f := strings.Fields(s)
	if len(f) < 2 || f[0] != "from" {
		return netip.Addr{}, false
	}
	return parseAddr(f[1])
}

// lastAddr — адрес перед последним «port N» строки «Connection closed by
// invalid user ИМЯ 192.0.2.1 port 22 [preauth]».
//
// v0.8.3: имя присылает клиент, и оно само может выглядеть как адрес: первое
// подходящее слово приписало бы баллы чужому адресу. Хвост строки sshd
// пишет сам.
func lastAddr(s string) (netip.Addr, bool) {
	f := strings.Fields(strings.TrimSuffix(s, "[preauth]"))
	n := len(f)
	if n >= 3 && f[n-2] == "port" {
		return parseAddr(f[n-3])
	}
	if n >= 1 { // старый sshd порт не пишет
		return parseAddr(f[n-1])
	}
	return netip.Addr{}, false
}

func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimRight(s, ":,"))
	return a.Unmap(), err == nil
}
