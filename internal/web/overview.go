package web

// v0.6 (Aegis 2.0): обзор — инциденты и «требует внимания».
// Сырые баны склеиваются в кампании: один перебор с сорока адресов — одна
// строка, а не сорок. Склейка считается на лету из таблицы bans, схема та же.

import (
	"bufio"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tsoyce/aegis/internal/store"
)

// incKind — вид кампании по первой причине бана. Порядок важен: подсеть и
// ручной бан узнаются раньше причин счёта.
func incKind(b store.Ban) (key, title string) {
	r := b.Reason
	switch {
	case b.By != "auto":
		return "manual", "Ручные баны"
	case strings.Contains(b.IP, "/"):
		return "crowd", "Атака из одной сети"
	case strings.HasPrefix(r, "неверный пароль root"):
		return "ssh_root", "Подбор пароля root"
	case strings.HasPrefix(r, "неверный пароль"), strings.HasPrefix(r, "чужое имя"), strings.Contains(r, "SSH"):
		return "ssh", "Подбор пароля SSH"
	case strings.HasPrefix(r, "ищет уязвимости"):
		return "scan", "Сканер уязвимостей"
	case strings.HasPrefix(r, "слишком часто"):
		return "rate", "Слишком частые запросы"
	case strings.HasPrefix(r, "много 404"):
		return "404", "Подбор адресов на сайтах"
	case strings.HasPrefix(r, "назвался"):
		return "fake", "Бот-самозванец"
	case strings.HasPrefix(r, "сеть хостинга"):
		return "dc", "Посетители из сетей хостинга"
	}
	return "other", "Прочие баны"
}

// incGap — пауза, после которой та же атака считается новой кампанией.
const incGap = time.Hour

type incident struct {
	Key, Title string
	From, To   time.Time
	IPs        []string // адреса и сети, по порядку появления
	Nets       int      // различных /24 (/48) среди адресов
	Applied    int      // сколько банов реально в фаерволе
	Example    string   // причина первого бана, без баллов
	Score      int      // наибольший счёт
}

func (i incident) N() int { return len(i.IPs) }

// OutText, OutClass — чем кончилось: для чипа справа.
func (i incident) OutText() string {
	switch {
	case i.Applied == 0:
		return "был бы бан"
	case i.Key == "crowd":
		return "бан сети"
	}
	return "бан"
}

func (i incident) OutClass() string {
	if i.Applied == 0 {
		return "c-w"
	}
	return "c-ban"
}

// Summary — вторая строка: размах и пример причины.
func (i incident) Summary() string {
	var parts []string
	if n := i.N(); n == 1 {
		parts = append(parts, i.IPs[0])
	} else if i.Key == "crowd" {
		parts = append(parts, fmt.Sprintf("%d сетей", n))
	} else {
		s := fmt.Sprintf("%d адресов", n)
		if i.Nets > 1 && i.Nets < n {
			s += fmt.Sprintf(" из %d сетей", i.Nets)
		}
		parts = append(parts, s)
	}
	if i.To.Sub(i.From) >= time.Minute {
		parts = append(parts, i.From.Local().Format("15:04")+"–"+i.To.Local().Format("15:04"))
	}
	if i.Example != "" {
		parts = append(parts, i.Example)
	}
	return strings.Join(parts, " · ")
}

// Href — куда ведёт строка: один адрес — его карточка, иначе история банов
// того же вида (v0.8.4; раньше — весь список банов).
func (i incident) Href() string {
	if i.N() == 1 && !strings.Contains(i.IPs[0], "/") {
		return "/ip/" + i.IPs[0]
	}
	return "/bans?kind=" + i.Key + "&view=past"
}

// incDay — v0.8.4: инциденты одного дня; открыт только самый свежий день,
// чтобы неделя на телефоне не растягивалась на десяток экранов.
type incDay struct {
	Title string
	Inc   []incident
	Open  bool
	Bans  int
}

var weekdays = [...]string{"вс", "пн", "вт", "ср", "чт", "пт", "сб"}

func incidentDays(inc []incident, now time.Time) []incDay {
	var out []incDay
	key := ""
	for _, i := range inc {
		t := i.To.Local()
		k := t.Format("2006-01-02")
		if k != key {
			key = k
			title := weekdays[t.Weekday()] + ", " + t.Format("02.01")
			switch k {
			case now.Local().Format("2006-01-02"):
				title = "Сегодня"
			case now.Local().AddDate(0, 0, -1).Format("2006-01-02"):
				title = "Вчера"
			}
			out = append(out, incDay{Title: title, Open: len(out) == 0})
		}
		d := &out[len(out)-1]
		d.Inc = append(d.Inc, i)
		d.Bans += i.N()
	}
	return out
}

// incidents — баны с since, склеенные в кампании, новые сверху.
func incidents(bans []store.Ban, since time.Time) []incident {
	var bs []store.Ban
	for _, b := range bans {
		if !b.At.Before(since) {
			bs = append(bs, b)
		}
	}
	sort.Slice(bs, func(a, b int) bool { return bs[a].At.Before(bs[b].At) })
	open := map[string]*incident{}
	seen := map[*incident]map[string]bool{}
	nets := map[*incident]map[netip.Prefix]bool{}
	var out []*incident
	for _, b := range bs {
		k, t := incKind(b)
		cur := open[k]
		if cur == nil || b.At.Sub(cur.To) > incGap {
			ex := firstReason(b.Reason)
			if k == "crowd" {
				ex, _, _ = strings.Cut(ex, ": ")
			}
			cur = &incident{Key: k, Title: t, From: b.At, Example: ex}
			open[k] = cur
			seen[cur] = map[string]bool{}
			nets[cur] = map[netip.Prefix]bool{}
			out = append(out, cur)
		}
		cur.To = b.At
		if b.Applied {
			cur.Applied++
		}
		if b.Score > cur.Score {
			cur.Score = b.Score
		}
		if !seen[cur][b.IP] {
			seen[cur][b.IP] = true
			cur.IPs = append(cur.IPs, b.IP)
			if a, err := netip.ParseAddr(b.IP); err == nil {
				p, _ := a.Prefix(netBits(a))
				nets[cur][p] = true
			}
		}
	}
	res := make([]incident, 0, len(out))
	for i := len(out) - 1; i >= 0; i-- {
		out[i].Nets = len(nets[out[i]])
		res = append(res, *out[i])
	}
	sort.SliceStable(res, func(a, b int) bool { return res[a].To.After(res[b].To) })
	return res
}

func netBits(a netip.Addr) int {
	if a.Is4() {
		return 24
	}
	return 48
}

// firstReason — первая причина без баллов: «ищет уязвимости: /.env».
func firstReason(r string) string {
	r, _, _ = strings.Cut(r, "; ")
	if i := strings.LastIndex(r, " (+"); i > 0 && strings.HasSuffix(r, ")") {
		r = r[:i]
	}
	if len([]rune(r)) > 90 {
		r = string([]rune(r)[:89]) + "…"
	}
	return r
}

// attn — пункт «Требует внимания». Level: bad (красный), warn, info.
type attn struct {
	Level, Title, D, Href string
}

func (s *Server) attention(now time.Time) []attn {
	var out []attn
	// Пауза и наблюдение уже видны полосой над каждой страницей.
	if u := s.OpenUntil(); !u.IsZero() {
		out = append(out, attn{"warn", "Вход в панель открыт для всех до " + u.Local().Format("15:04"), "Страница входа видна всем, войти можно только через SSO.", "/access"})
	}
	if ls, _ := s.S.NewLogins(now.Add(-24 * time.Hour)); len(ls) > 0 {
		var who []string
		for _, l := range ls {
			who = append(who, l[0]+" с "+l[1])
		}
		out = append(out, attn{"bad", fmt.Sprintf("Новые входы по SSH за сутки: %d", len(ls)), strings.Join(who, ", "), "/ssh"})
	}
	for _, r := range s.healthRows(now) {
		if r.Bad {
			out = append(out, attn{"warn", r.K + ": " + r.V, r.D, "/health"})
		}
	}
	return out
}

// sysload — нагрузка, память и диск этого сервера для карточки на обзоре.
// Без /proc (не Linux) — нули, карточка их не показывает.
type sysload struct {
	Load1             float64
	LoadPct           int // load1 на ядро, до 100
	MemPct, DiskPct   int
	MemUsed, MemAll   int64 // МБ
	DiskFree, DiskAll int64 // ГБ
}

func readSysload(dir string) sysload {
	var l sysload
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			l.Load1, _ = strconv.ParseFloat(f[0], 64)
			l.LoadPct = min(100, int(l.Load1*100/float64(runtime.NumCPU())))
		}
	}
	if f, err := os.Open("/proc/meminfo"); err == nil {
		var total, avail int64
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			k, v, _ := strings.Cut(sc.Text(), ":")
			n, _ := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
			switch k {
			case "MemTotal":
				total = n
			case "MemAvailable":
				avail = n
			}
		}
		f.Close()
		if total > 0 {
			l.MemAll, l.MemUsed = total>>10, (total-avail)>>10
			l.MemPct = int((total - avail) * 100 / total)
		}
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(dir, &fs) == nil && fs.Blocks > 0 {
		all, free := fs.Blocks*uint64(fs.Bsize), fs.Bavail*uint64(fs.Bsize)
		l.DiskAll, l.DiskFree = int64(all>>30), int64(free>>30)
		l.DiskPct = int((all - free) * 100 / all)
	}
	return l
}

// find — v0.6: поиск из шапки (Ctrl+K). Адрес — его карточка, подсеть — её
// адрес, сайт — лента этого сайта. Иначе страница «ничего не нашлось».
func (s *Server) find(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if a, err := netip.ParseAddr(q); err == nil {
		http.Redirect(w, r, "/ip/"+a.Unmap().String(), http.StatusSeeOther)
		return
	}
	if p, err := netip.ParsePrefix(q); err == nil && p.Bits() == p.Addr().BitLen() {
		http.Redirect(w, r, "/ip/"+p.Addr().String(), http.StatusSeeOther)
		return
	}
	var sites []string
	if q != "" {
		all, _ := s.S.Top("site", "source='web' AND site<>''", time.Now().Add(-7*24*time.Hour), 200)
		lq := strings.ToLower(q)
		for _, st := range all {
			if strings.EqualFold(st[0], q) {
				http.Redirect(w, r, "/feed?site="+url.QueryEscape(st[0]), http.StatusSeeOther)
				return
			}
			if strings.Contains(strings.ToLower(st[0]), lq) {
				sites = append(sites, st[0])
			}
		}
	}
	s.render(w, r, "find", map[string]any{"Title": "Поиск", "Q": q, "Sites": sites})
}
