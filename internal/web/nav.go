package web

// v0.6.3: карта разделов. Пять разделов наверху, у каждого свои вкладки:
// «Обзор» — что сейчас; «События» — что происходит; «Защита» — что делает
// Aegis; «Серверы» — где он стоит; «Панель» — кто и как в неё входит.
// Меню и вкладки строятся здесь по имени страницы, шаблоны их не знают.

import (
	"net/http"
	"net/netip"
	"strings"
	"time"
)

type navTab struct {
	Href, Text string
	On         bool
}

type section struct {
	Key, Text, Href string
	Pages           []string // страницы раздела; первая — вкладка по умолчанию
	Tabs            [][2]string
}

var sections = []section{
	{Key: "summary", Text: "Обзор", Href: "/", Pages: []string{"summary", "find"}},
	{Key: "events", Text: "События", Href: "/incidents", Pages: []string{"incidents", "feed", "ssh", "ip"},
		Tabs: [][2]string{{"/incidents", "Инциденты"}, {"/feed", "Лента"}, {"/ssh", "SSH"}}},
	{Key: "protect", Text: "Защита", Href: "/mode", Pages: []string{"mode", "bans", "allow", "bots", "learn"},
		Tabs: [][2]string{{"/mode", "Режим"}, {"/bans", "Баны"}, {"/allow", "Белый список"}, {"/bots", "Боты"}, {"/learn", "Опыт"}}},
	{Key: "servers", Text: "Серверы", Href: "/servers", Pages: []string{"servers", "server", "health"},
		Tabs: [][2]string{{"/servers", "Серверы"}, {"/health", "Здоровье"}}},
	{Key: "panel", Text: "Панель", Href: "/access", Pages: []string{"access", "audit"},
		Tabs: [][2]string{{"/access", "Доступ"}, {"/audit", "Журнал действий"}}},
}

// tabPage — какая страница стоит за вкладкой (по адресу).
var tabPage = map[string][]string{
	"/incidents": {"incidents"}, "/feed": {"feed"}, "/ssh": {"ssh"},
	"/mode": {"mode"}, "/bans": {"bans"}, "/allow": {"allow"}, "/bots": {"bots"}, "/learn": {"learn"},
	"/servers": {"servers", "server"}, "/health": {"health"},
	"/access": {"access"}, "/audit": {"audit"},
}

// nav — раздел страницы и вкладки этого раздела. Вкладка «Опыт» видна,
// только когда у панели есть такой экран.
func (s *Server) nav(page string) (string, []navTab) {
	for _, sec := range sections {
		for _, p := range sec.Pages {
			if p != page {
				continue
			}
			var tabs []navTab
			for _, t := range sec.Tabs {
				if t[0] == "/learn" && s.t["learn"] == nil {
					continue
				}
				on := false
				for _, tp := range tabPage[t[0]] {
					on = on || tp == page
				}
				tabs = append(tabs, navTab{Href: t[0], Text: t[1], On: on})
			}
			return sec.Key, tabs
		}
	}
	return "", nil
}

func ownViewer(s *Server, r *http.Request) bool {
	own, _ := s.E.Allow.Allowed(viewer(r))
	return own
}

// allowPage — v0.7: белый список в одном месте (раньше — на двух экранах).
func (s *Server) allowPage(w http.ResponseWriter, r *http.Request) {
	notes := map[string]string{}
	if al, err := s.S.Allows(); err == nil {
		for _, a := range al {
			notes[a[0]] = a[1]
		}
	}
	type row struct{ CIDR, Note string }
	var rows []row
	for _, p := range s.E.Allow.Prefixes() {
		n, ok := notes[p.String()]
		if !ok {
			n = "из конфига"
		}
		rows = append(rows, row{p.String(), n})
	}
	ip := viewer(r)
	own, why := s.E.Allow.Allowed(ip)
	s.render(w, r, "allow", map[string]any{"Title": "Белый список", "Rows": rows, "Viewer": ip.String(),
		"Own": own, "Why": why, "Msg": r.URL.Query().Get("m")})
}

func (s *Server) allowAdd(w http.ResponseWriter, r *http.Request) {
	v := strings.TrimSpace(r.FormValue("cidr"))
	note := strings.TrimSpace(r.FormValue("note"))
	if note == "" {
		note = "из панели"
	}
	msg := "Добавлено в белый список"
	if _, err := netip.ParsePrefix(v); err != nil {
		if _, err := netip.ParseAddr(v); err != nil {
			msg = "Не похоже на адрес или сеть: " + v
			http.Redirect(w, r, "/allow?m="+urlq(msg), http.StatusSeeOther)
			return
		}
	}
	if err := s.E.AddAllow(v, note); err != nil {
		msg = err.Error()
	}
	s.E.Audit(s.session(r).Sub, "allow", v, msg)
	http.Redirect(w, r, "/allow?m="+urlq(msg), http.StatusSeeOther)
}

// auditPage — v0.7: журнал действий отдельно от «Здоровья».
func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	a, _ := s.S.Audit(300)
	s.render(w, r, "audit", map[string]any{"Title": "Журнал действий", "Audit": a, "Now": time.Now()})
}

// barRow — строка «топа» с долей от первой для полоски.
type barRow struct {
	K string
	N int
	W int
}

func topBars(rows [][2]string, _ error) []barRow {
	var out []barRow
	max := 0
	for _, r := range rows {
		if r[0] == "" {
			continue // корзина «не бот» — это люди, их считают отдельно
		}
		n := 0
		for _, c := range r[1] {
			if c >= '0' && c <= '9' {
				n = n*10 + int(c-'0')
			}
		}
		if n > max {
			max = n
		}
		out = append(out, barRow{K: r[0], N: n})
	}
	for i := range out {
		if max > 0 {
			out[i].W = out[i].N * 100 / max
		}
	}
	return out
}
