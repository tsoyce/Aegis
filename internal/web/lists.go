package web

// v0.8.4 «Порядок»: длинные списки панели — поиск, отбор по виду и страницы.

import (
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tsoyce/aegis/internal/engine"
	"github.com/tsoyce/aegis/internal/store"
)

// banPage — строк на странице банов: на телефоне это примерно три экрана.
const banPage = 40

type kindTab struct {
	Key, Title string
	N          int
	On         bool
	Href       string
}

type pageLink struct {
	N    int
	Href string
	On   bool
}

// banQuery — что выбрано на экране банов; Href собирает ссылку с заменой одного поля.
type banQuery struct {
	Q, Kind, View string
	Page          int
}

func (q banQuery) Href(k, v string) string {
	u := url.Values{}
	set := func(name, val string) {
		if val != "" {
			u.Set(name, val)
		}
	}
	set("q", q.Q)
	set("kind", q.Kind)
	set("view", q.View)
	if q.Page > 1 {
		u.Set("p", strconv.Itoa(q.Page))
	}
	if k != "p" {
		u.Del("p") // другой отбор — с первой страницы
	}
	if v == "" || (k == "p" && v == "1") {
		u.Del(k)
	} else {
		u.Set(k, v)
	}
	if len(u) == 0 {
		return "/bans"
	}
	return "/bans?" + u.Encode()
}

// banMatch — адрес или причина содержат строку поиска (без учёта регистра).
func banMatch(b store.Ban, q string) bool {
	if q == "" {
		return true
	}
	q = strings.ToLower(q)
	return strings.Contains(strings.ToLower(b.IP), q) || strings.Contains(strings.ToLower(b.Reason), q)
}

// filterBans отбирает баны и считает виды по отбору поиска (до отбора по виду),
// чтобы числа на вкладках видов совпадали с тем, что откроется.
func filterBans(all []store.Ban, q banQuery) (out []store.Ban, kinds []kindTab) {
	count := map[string]int{}
	title := map[string]string{}
	var order []string
	for _, b := range all {
		if !banMatch(b, q.Q) {
			continue
		}
		k, t := incKind(b)
		if count[k] == 0 {
			order = append(order, k)
			title[k] = t
		}
		count[k]++
		if q.Kind == "" || q.Kind == k {
			out = append(out, b)
		}
	}
	total := 0
	for _, k := range order {
		total += count[k]
	}
	kinds = append(kinds, kindTab{Key: "", Title: "Все", N: total, On: q.Kind == "", Href: q.Href("kind", "")})
	for _, k := range order {
		kinds = append(kinds, kindTab{Key: k, Title: title[k], N: count[k], On: q.Kind == k, Href: q.Href("kind", k)})
	}
	return out, kinds
}

// paginate режет список и даёт ссылки на страницы (не больше 7: края и соседи).
func paginate(n, page, per int, q banQuery) (from, to int, links []pageLink) {
	pages := (n + per - 1) / per
	if page < 1 {
		page = 1
	}
	if pages > 0 && page > pages {
		page = pages
	}
	from = (page - 1) * per
	if from < 0 {
		from = 0
	}
	to = min(from+per, n)
	if pages <= 1 {
		return from, to, nil
	}
	for i := 1; i <= pages; i++ {
		if i == 1 || i == pages || (i >= page-2 && i <= page+2) {
			if len(links) > 0 && links[len(links)-1].N != i-1 {
				links = append(links, pageLink{}) // разрыв «…»
			}
			links = append(links, pageLink{N: i, Href: q.Href("p", strconv.Itoa(i)), On: i == page})
		}
	}
	return from, to, links
}

func (s *Server) bans(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	v := r.URL.Query()
	q := banQuery{Q: strings.TrimSpace(v.Get("q")), Kind: v.Get("kind"), View: v.Get("view")}
	q.Page, _ = strconv.Atoi(v.Get("p"))
	if q.View != "past" && q.View != "repeat" {
		q.View = ""
	}
	// Число на «Действуют» — по той же выборке, что и список, а не по памяти
	// движка: иначе после перезапуска или в наблюдении они расходятся.
	active, _ := s.S.Bans(now, true, 5000)
	active = dedupBans(active)
	nActive := len(active)
	all := active
	if q.View == "past" {
		all, _ = s.S.Bans(now, false, 2000)
	}
	data := map[string]any{"Title": "Баны", "BQ": q, "NActive": nActive, "Now": now, "Msg": v.Get("m"), "Err": v.Get("e")}
	if q.View == "repeat" {
		// v0.8.4: повторные нарушители — кого правила банили не меньше двух раз.
		offs, err := s.E.Offenders(500)
		if err != nil {
			data["Err"] = err.Error()
		}
		var keep []engine.Offender
		for _, o := range offs {
			if banMatch(store.Ban{IP: o.IP, Reason: o.Reason}, q.Q) {
				keep = append(keep, o)
			}
		}
		from, to, pages := paginate(len(keep), q.Page, banPage, q)
		data["Rows"], data["Offenders"], data["N"], data["From"], data["To"], data["Pages"] = keep[from:to], keep[from:to], len(keep), from+1, to, pages
		s.render(w, r, "bans", data)
		return
	}
	rows, kinds := filterBans(all, q)
	from, to, pages := paginate(len(rows), q.Page, banPage, q)
	data["Rows"], data["N"], data["From"], data["To"], data["Kinds"], data["Pages"] = rows[from:to], len(rows), from+1, to, kinds, pages
	s.render(w, r, "bans", data)
}

// dedupBans — после продления у адреса две действующие записи; показываем
// последнюю (список идёт от новых к старым).
func dedupBans(bs []store.Ban) []store.Ban {
	seen := map[string]bool{}
	out := bs[:0:0]
	for _, b := range bs {
		if !seen[b.IP] {
			seen[b.IP] = true
			out = append(out, b)
		}
	}
	return out
}

// extendBan — v0.8.4: продлить действующий бан. Срок добавляется к оставшемуся,
// а не отсчитывается заново, чтобы «продлить» никогда не укорачивало бан.
func (s *Server) extendBan(w http.ResponseWriter, r *http.Request) {
	t := r.FormValue("target")
	add := map[string]time.Duration{"1d": 24 * time.Hour, "7d": 7 * 24 * time.Hour}[r.FormValue("add")]
	now := time.Now()
	var cur *store.Ban
	active, _ := s.S.Bans(now, true, 5000)
	for i := range active {
		if active[i].IP == t {
			cur = &active[i]
			break
		}
	}
	msg, key := "", "e"
	switch {
	case add == 0:
		msg = "Неизвестный срок продления"
	case cur == nil:
		msg = t + ": действующего бана нет"
	default:
		ttl := cur.Until.Sub(now) + add
		var err error
		if p, perr := netip.ParsePrefix(t); perr == nil {
			_, err = s.E.ManualBanNet(p, ttl, "продлён вручную")
		} else if a, aerr := netip.ParseAddr(t); aerr == nil {
			_, err = s.E.ManualBan(a.Unmap(), ttl, "продлён вручную")
		} else {
			err = aerr
		}
		msg, key = t+": бан продлён до "+now.Add(ttl).Local().Format("02.01 15:04"), "m"
		if err != nil {
			msg, key = err.Error(), "e"
		}
	}
	s.E.Audit(s.session(r).Sub, "ban_extend", t, msg)
	back := url.Values{key: {msg}}
	for _, k := range []string{"q", "kind", "p"} {
		if v := r.FormValue(k); v != "" {
			back.Set(k, v)
		}
	}
	http.Redirect(w, r, "/bans?"+back.Encode(), http.StatusSeeOther)
}

// plural — русское окончание числа: 1 атака, 2 атаки, 5 атак, 21 атака.
func plural(n int, one, few, many string) string {
	n %= 100
	if n >= 11 && n <= 14 {
		return many
	}
	switch n % 10 {
	case 1:
		return one
	case 2, 3, 4:
		return few
	}
	return many
}

// sumStats — тяжёлые счётчики обзора по таблице событий. v0.8.4: на большой
// базе они занимают большую часть времени страницы, а меняются медленно,
// поэтому кешируются на statsTTL. Баны, режим и входы остаются живыми.
type sumStats struct {
	Fails, FailIPs, Inv, Web, AiN, AiBots, Hum, HumanIPs int
	Hourly                                               []int
	TopSSH                                               []barRow
	TopBots                                              [][2]string
	At                                                   time.Time
}

var statsTTL = time.Minute

var sumCache struct {
	sync.Mutex
	m map[*Server]sumStats
}

func (s *Server) sumStats(now time.Time) sumStats {
	sumCache.Lock()
	st, ok := sumCache.m[s]
	sumCache.Unlock()
	if ok && now.Sub(st.At) < statsTTL {
		return st
	}
	day := now.Add(-24 * time.Hour)
	st = sumStats{At: now}
	st.Fails, st.FailIPs = s.S.Count("ssh", "ssh_fail", day)
	st.Inv, _ = s.S.Count("ssh", "ssh_invalid_user", day)
	st.Web = sum(s.S.Hourly("web", "web_hit", now, 24))
	st.AiN, st.AiBots = s.S.CountBot("ai", day)
	s.S.DB.QueryRow(`SELECT count(*), count(DISTINCT ip) FROM events WHERE source='web' AND bot_kind='' AND ts>=?`, day.UnixMilli()).Scan(&st.Hum, &st.HumanIPs)
	st.Hourly = s.S.Hourly("ssh", "ssh_fail", now, 24)
	st.TopSSH = topBars(s.S.Top("ip", "source='ssh' AND kind='ssh_fail'", day, 5))
	tb, _ := topBotsDay(s.S, day)
	if len(tb) > 4 {
		tb = tb[:4]
	}
	st.TopBots = tb
	sumCache.Lock()
	if sumCache.m == nil {
		sumCache.m = map[*Server]sumStats{}
	}
	sumCache.m[s] = st
	sumCache.Unlock()
	return st
}
