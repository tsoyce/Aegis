package parse

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/event"
)

const clfTime = "02/Jan/2006:15:04:05 -0700"

// Web разбирает строку access-лога в формате combined (nginx и Apache),
// в том числе с именем хоста первым полем (vhost_combined).
// site — имя сайта, если оно известно по имени файла; поле хоста в строке
// важнее.
func Web(line, site string) (event.Event, bool) {
	ev := event.Event{Source: event.SourceWeb, Kind: event.WebHit, Site: site}
	f1, rest, ok := strings.Cut(line, " ")
	if !ok {
		return ev, false
	}
	ip, err := netip.ParseAddr(f1)
	if err != nil {
		// Первым полем мог быть хост: «example.com:443 192.0.2.1 - - […]».
		h := f1
		f1, rest, ok = strings.Cut(rest, " ")
		if !ok {
			return ev, false
		}
		if ip, err = netip.ParseAddr(f1); err != nil {
			return ev, false
		}
		if i := strings.LastIndexByte(h, ':'); i > 0 {
			h = h[:i]
		}
		ev.Site = h
	}
	ev.IP = ip.Unmap()

	t, rest, ok := clfDate(rest)
	if !ok {
		return ev, false
	}
	ev.Time = t

	req, rest, ok := quoted(rest)
	if !ok {
		return ev, false
	}
	if m, r, ok := strings.Cut(req, " "); ok {
		ev.Verb = m
		ev.Path, _, _ = strings.Cut(r, " ")
	} else {
		ev.Path = req // мусор вместо запроса, например TLS на 80-м порту
	}

	fs := strings.Fields(rest)
	if len(fs) < 1 {
		return ev, false
	}
	ev.Status, _ = strconv.Atoi(fs[0])
	if len(fs) > 1 {
		ev.Bytes, _ = strconv.ParseInt(fs[1], 10, 64)
	}
	// referer и user-agent
	if k := strings.IndexByte(rest, '"'); k >= 0 {
		if _, r2, ok := quoted(rest[k:]); ok {
			if ua, _, ok := quoted(r2); ok {
				ev.UA = ua
			}
		}
	}
	return ev, true
}

// clfDate находит «[дата]» и возвращает остаток строки после неё.
//
// v0.8.3: поля до даты — ident и имя из Basic-авторизации — присылает
// посетитель, и скобки в них бывают любые. Поэтому берётся последняя
// настоящая дата перед кавычкой запроса: кавычку в имени nginx и Apache
// экранируют, и подделать это место именем нельзя.
func clfDate(s string) (time.Time, string, bool) {
	head := s
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			head = s[:i]
			break
		}
	}
	for i := strings.LastIndexByte(head, '['); i >= 0; i = strings.LastIndexByte(head[:i], '[') {
		j := i + 1 + len(clfTime)
		if j >= len(head) || head[j] != ']' {
			continue
		}
		if t, err := time.Parse(clfTime, head[i+1:j]); err == nil {
			return t, s[j+1:], true
		}
	}
	return time.Time{}, s, false
}

// quoted читает первое поле в кавычках с учётом \" внутри.
func quoted(s string) (string, string, bool) {
	k := strings.IndexByte(s, '"')
	if k < 0 {
		return "", s, false
	}
	s = s[k+1:]
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			b.WriteByte(s[i+1])
			i++
			continue
		}
		if c == '"' {
			return b.String(), s[i+1:], true
		}
		b.WriteByte(c)
	}
	return "", s, false
}
