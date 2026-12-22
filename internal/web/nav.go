package web

// v0.6.3: карта разделов. Пять разделов наверху, у каждого свои вкладки:
// «Обзор» — что сейчас; «События» — что происходит; «Защита» — что делает
// Aegis; «Серверы» — где он стоит; «Панель» — кто и как в неё входит.
// Меню и вкладки строятся здесь по имени страницы, шаблоны их не знают.

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/allow"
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
	type row struct {
		CIDR, Note, Source string
		Can                bool // можно убрать из панели
	}
	var rows []row
	for _, x := range s.E.Allow.Entries() {
		note := x.Note
		if note == defaultNote[x.Source] {
			note = "" // подпись повторяла бы заголовок группы
		}
		rows = append(rows, row{x.Prefix.String(), note, string(x.Source), x.Source == allow.Panel})
	}
	// v0.8.4 (панель): записи по источникам — сначала то, что можно менять здесь.
	var groups []allowGroup
	for _, g := range allowGroups {
		var gr []row
		for _, x := range rows {
			if x.Source == g.Source {
				gr = append(gr, x)
			}
		}
		if len(gr) > 0 {
			groups = append(groups, allowGroup{Title: g.Title, Hint: g.Hint, Source: g.Source, Rows: gr, Fold: g.Source == string(allow.Builtin)})
		}
	}
	ip := viewer(r)
	own, why := s.E.Allow.Allowed(ip)
	q := r.URL.Query()
	s.render(w, r, "allow", map[string]any{"Title": "Белый список", "Rows": rows, "Groups": groups, "Viewer": ip.String(),
		"Own": own, "Why": why, "Msg": q.Get("m"), "Err": q.Get("e")})
}

func (s *Server) allowAdd(w http.ResponseWriter, r *http.Request) {
	v := strings.TrimSpace(r.FormValue("cidr"))
	act, msg, err := "allow", "Добавлено в белый список", error(nil)
	if r.FormValue("do") == "remove" {
		act, msg = "allow_del", "Убрано из белого списка: "+v
		err = s.allowRemove(viewer(r), v)
	} else {
		note := strings.TrimSpace(r.FormValue("note"))
		if note == "" {
			note = "из панели"
		}
		err = s.E.AddAllow(v, note)
	}
	key := "m"
	if err != nil {
		msg, key = err.Error(), "e" // v0.8.4: отказ — красным, а не баннером успеха
	}
	s.E.Audit(s.session(r).Sub, act, v, msg)
	http.Redirect(w, r, "/allow?"+key+"="+urlq(msg), http.StatusSeeOther)
}

// allowRemove — v0.8.4. Последнюю запись, под которой пришёл сам нажавший,
// при включённой защите не убрать: следующей опечатки в пароле хватило бы,
// чтобы запереть себя.
func (s *Server) allowRemove(from netip.Addr, v string) error {
	p, err := allow.ParsePrefix(v)
	if err != nil {
		return err
	}
	if s.E.Enforcing() && p.Contains(from) {
		other := false
		for _, x := range s.E.Allow.Entries() {
			other = other || x.Prefix.Contains(from) && !(x.Prefix == p && x.Source == allow.Panel)
		}
		if !other {
			return fmt.Errorf("под этой записью вы сейчас вошли (%s): сначала добавьте другую или отключите защиту", from)
		}
	}
	return s.E.RemoveAllow(v)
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

// allowGroup — записи белого списка одного источника.
type allowGroup struct {
	Title, Hint, Source string
	Rows                any
	Fold                bool // свёрнута: встроенные сети нужны редко
}

var defaultNote = map[allow.Source]string{allow.Builtin: "встроено", allow.Config: "конфиг", allow.Server: "адрес сервера"}

// allowGroups — порядок и подписи источников (allow.Source).
var allowGroups = []struct{ Source, Title, Hint string }{
	{string(allow.Panel), "Добавлены в панели", "Их можно убрать здесь же."},
	{string(allow.Main), "С основного сервера", "Общий список: меняется в панели основного сервера."},
	{string(allow.Config), "Из конфига", "Меняются в /etc/aegis/aegis.toml, раздел [allow]."},
	{string(allow.Server), "Адреса этого сервера", "Aegis добавляет их сам, чтобы сервер не забанил себя."},
	{string(allow.Fail2ban), "Из fail2ban", "Строка ignoreip в настройках fail2ban."},
	{string(allow.Builtin), "Встроенные", "Локальные и служебные сети. Они есть всегда."},
}
