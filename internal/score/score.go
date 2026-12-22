// Package score — оценщик риска: счёт 0–100 у каждого адреса и список
// причин с весами. Баллы со временем остывают (период полураспада), так что
// давний шум не тянет адрес в бан.
package score

import (
	"math"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/tsoyce/aegis/internal/bots"
	"github.com/tsoyce/aegis/internal/event"
)

// Weights — веса причин. Значения по умолчанию подобраны так, что
// 6 неверных паролей root подряд (96) или 3 пробы сканера (96) дают бан (90).
type Weights struct {
	SSHFailRoot    float64 `toml:"ssh_fail_root"`
	SSHFail        float64 `toml:"ssh_fail"`
	SSHInvalidUser float64 `toml:"ssh_invalid_user"`
	SSHPreauth     float64 `toml:"ssh_preauth"`
	Scanner        float64 `toml:"scanner"`
	FakeBot        float64 `toml:"fake_bot"`
	Rate           float64 `toml:"rate"`
	Many404        float64 `toml:"many_404"`
	XMLRPC         float64 `toml:"xmlrpc_post"`
	WPLogin        float64 `toml:"wp_login_post"`
	AppLoginFail   float64 `toml:"app_login_fail"`
	AppSignupBot   float64 `toml:"app_signup_bot"`
	AppBlocked     float64 `toml:"app_blocked"`
	// v0.3: адрес из сети хостинга — добавка к первой же плохой причине.
	DataCenter float64 `toml:"data_center"`
}

func DefaultWeights() Weights {
	return Weights{SSHFailRoot: 16, SSHFail: 11, SSHInvalidUser: 8, SSHPreauth: 3,
		Scanner: 32, FakeBot: 95, Rate: 20, Many404: 20,
		// v1: на живом сервере нашёлся перебор WordPress через POST /xmlrpc.php
		// (отвечает 200, fail2ban не видит): ~20 запросов подряд — бан.
		XMLRPC: 5, WPLogin: 4,
		// События сайтов по API: 15 неудачных входов подряд — бан на сервере.
		AppLoginFail: 6, AppSignupBot: 30, AppBlocked: 50,
		// Сам по себе дата-центр не повод: только усиливает плохое поведение
		// (перебор root по SSH из облака — бан на пятой попытке, а не шестой).
		DataCenter: 10}
}

// Thresholds — пороги уровня.
type Thresholds struct {
	Watch float64 `toml:"watch"`
	Limit float64 `toml:"limit"`
	Ban   float64 `toml:"ban"`
}

func DefaultThresholds() Thresholds { return Thresholds{Watch: 40, Limit: 70, Ban: 90} }

// Level — что делать с адресом.
type Level string

const (
	OK    Level = "ok"
	Watch Level = "watch"
	Limit Level = "limit"
	Ban   Level = "ban"
)

// Reason — одна причина в счёте.
type Reason struct {
	Key    string
	Text   string
	Points float64 // текущее, уже остывшее значение
	Count  int
	Last   time.Time
}

type acc struct {
	text   string
	points float64 // на момент at
	at     time.Time
	count  int
}

// State — всё, что известно об адресе в памяти.
type State struct {
	IP        netip.Addr
	FirstSeen time.Time
	LastSeen  time.Time
	Hits      int
	Bot       bots.Bot
	BotOK     bots.Verdict
	Sites     map[string]int

	reasons map[string]*acc
	minute  time.Time
	perMin  int
	rateHit time.Time
	win404  time.Time
	n404    int
	geoDone bool
	pastOK  bool          // прошлое адреса уже учтено (до следующего бана)
	tries   *[24]slowHour // v0.8.4: неудачные входы по SSH по часам суток
	// Asked — когда впервые спросили DNS об этом «поисковике» (v0.8.3).
	Asked time.Time
}

// Scorer держит состояния адресов. Не потокобезопасен: им владеет движок.
type Scorer struct {
	W        Weights
	T        Thresholds
	HalfLife time.Duration
	Scanner  []string // шаблоны путей сканеров
	RateMin  int      // запросов в минуту с одного адреса, выше — причина
	Max404   int      // 404 за 10 минут, выше — причина
	MaxIPs   int      // предел адресов в памяти
	// Geo — v0.3: сеть адреса: подпись и «хостинг ли». nil — без гео.
	Geo func(netip.Addr) (org string, hosting bool)
	// DCBoost — v0.7 «осада»: множитель веса «сеть хостинга» в момент t
	// (2 во время осады в бою, иначе 1). nil — 1.
	DCBoost func(time.Time) float64

	// Past — v0.8.4: добавка за прошлое адреса (прошлые баны, атаки на
	// других серверах) к первой плохой причине. nil — без неё.
	Past func(ip netip.Addr, t time.Time) (pts float64, text string)
	// SlowSSH — v0.8.4: неудачных входов по SSH за сутки, после которых бан,
	// даже если баллы между ними успевают остыть. 0 — выключено.
	SlowSSH int

	ips map[netip.Addr]*State
}

type slowHour struct {
	hour int64
	n    int
}

func New() *Scorer {
	return &Scorer{W: DefaultWeights(), T: DefaultThresholds(), HalfLife: time.Hour,
		Scanner: DefaultScanner, RateMin: 240, Max404: 40, MaxIPs: 60_000,
		ips: map[netip.Addr]*State{}}
}

// DefaultScanner — пути, которые ищут сканеры уязвимостей. /wp-admin и
// /wp-login.php здесь нет намеренно: на сервере могут быть живые WordPress.
var DefaultScanner = []string{
	"/.env", "/.git/", "/.git/config", "/.svn/", "/.aws/", "/.ssh/", "/.DS_Store", "/.htpasswd",
	"/wp-config.php.", "/wp-config.bak", "/phpmyadmin", "/pma/", "/myadmin", "/phpMyAdmin",
	"/vendor/phpunit", "eval-stdin.php", "/cgi-bin/", "/boaform", "/HNAP1", "/actuator/",
	"/server-status", "/.vscode/", "/sftp-config.json", "/config.json", "/backup.sql", "/dump.sql",
	"/shell.php", "/wso.php", "/alfa.php", "/xleet", "/.well-known/acme-challenge/../",
	"/owa/auth", "/ecp/", "/remote/fgt_lang", "/geoserver/", "/solr/", "/druid/", "/console/",
	"/setup.cgi", "/GponForm", "/autodiscover/", "/telescope/requests", "/_ignition/",
}

// Has — есть ли у адреса причина key (v0.5: жёсткие причины — метки опыта).
func (st *State) Has(key string) bool { _, ok := st.reasons[key]; return ok }

// Get — состояние адреса (nil, если не видели).
func (s *Scorer) Get(ip netip.Addr) *State { return s.ips[ip] }

func (s *Scorer) state(ip netip.Addr, t time.Time) *State {
	st := s.ips[ip]
	if st == nil {
		if len(s.ips) >= s.MaxIPs {
			s.Prune(t, true)
		}
		st = &State{IP: ip, FirstSeen: t, Sites: map[string]int{}, reasons: map[string]*acc{}}
		s.ips[ip] = st
	}
	if t.After(st.LastSeen) {
		st.LastSeen = t
	}
	return st
}

// Observe учитывает событие и возвращает состояние адреса.
func (s *Scorer) Observe(ev event.Event) *State {
	st := s.state(ev.IP, ev.Time)
	st.Hits++
	t := ev.Time
	switch ev.Kind {
	case event.SSHFail:
		if !strings.HasPrefix(ev.User, "?") { // их считает SSHInvalidUser
			s.slow(st, t)
		}
		switch {
		case ev.User == "root":
			s.add(st, t, "ssh_root", "неверный пароль root по SSH", s.W.SSHFailRoot)
		case strings.HasPrefix(ev.User, "?"):
			s.add(st, t, "ssh_invalid", "SSH: перебор несуществующих имён", s.W.SSHInvalidUser)
		default:
			s.add(st, t, "ssh_fail", "неверный пароль по SSH", s.W.SSHFail)
		}
	case event.SSHInvalidUser:
		s.slow(st, t)
		s.add(st, t, "ssh_invalid", "SSH: перебор несуществующих имён", s.W.SSHInvalidUser)
	case event.SSHPreauth:
		s.add(st, t, "ssh_preauth", "SSH: обрыв до входа", s.W.SSHPreauth)
	case event.SSHAccepted:
		// Удачный вход по ключу снимает SSH-подозрения: это свой.
		if ev.Method == "publickey" {
			for _, k := range []string{"ssh_root", "ssh_invalid", "ssh_fail", "ssh_preauth", "ssh_slow"} {
				delete(st.reasons, k)
			}
			st.tries = nil
		}
	case event.WebHit:
		s.web(st, ev)
	case event.AppLoginFail:
		s.add(st, t, "app_login", ev.Site+": неудачные входы", s.W.AppLoginFail)
	case event.AppSignupBot:
		s.add(st, t, "app_signup_bot", ev.Site+": бот на регистрации", s.W.AppSignupBot)
	case event.AppBlocked:
		s.add(st, t, "app_blocked", ev.Site+": адрес закрыт правилом сайта", s.W.AppBlocked)
	}
	// login_ok счёт не снимает: иначе перебор разбавляют входами в свой аккаунт.
	return st
}

// slow — v0.8.4: перебор не спеша. Попытка раз в час остывает раньше, чем
// приходит следующая, и по баллам такой адрес не банился никогда.
func (s *Scorer) slow(st *State, t time.Time) {
	if s.SlowSSH <= 0 {
		return
	}
	h := t.Unix() / 3600
	if st.tries == nil { // у большинства адресов SSH нет вовсе: не держать массив зря
		st.tries = new([24]slowHour)
	}
	x := &st.tries[h%24]
	if x.hour != h {
		*x = slowHour{hour: h}
	}
	x.n++
	n := 0
	for _, y := range st.tries {
		if y.hour > h-24 && y.hour <= h {
			n += y.n
		}
	}
	if n >= s.SlowSSH && st.reasons["ssh_slow"] == nil {
		s.add(st, t, "ssh_slow", "перебор по SSH не спеша: "+itoa(n)+" попыток за сутки", s.T.Ban)
	}
}

func (s *Scorer) web(st *State, ev event.Event) {
	t := ev.Time
	if ev.Site != "" {
		st.Sites[ev.Site]++
	}
	if st.Bot.Name == "" || st.Bot.Kind == bots.Human {
		st.Bot = bots.Identify(ev.UA)
	}
	// v0.8.3: подтверждённый поисковик ходит по чужим ссылкам, в том числе по
	// нарочно подброшенным на /.env, — это не повод закрыть сайты от поиска.
	if p := s.scannerHit(ev.Path, ev.Status); p != "" && st.BotOK != bots.Genuine {
		s.add(st, t, "scan", "ищет уязвимости: "+p, s.W.Scanner)
	}
	if ev.Verb == "POST" {
		l := strings.ToLower(ev.Path)
		switch {
		case strings.HasSuffix(strings.SplitN(l, "?", 2)[0], "/xmlrpc.php"):
			s.add(st, t, "xmlrpc", "WordPress: POST в xmlrpc.php (перебор паролей)", s.W.XMLRPC)
		case strings.HasSuffix(strings.SplitN(l, "?", 2)[0], "/wp-login.php"):
			s.add(st, t, "wp_login", "WordPress: много попыток входа", s.W.WPLogin)
		}
	}
	if st.BotOK == bots.Genuine {
		return // настоящему поисковику частота и 404 простительны
	}
	m := t.Truncate(time.Minute)
	if !m.Equal(st.minute) {
		st.minute, st.perMin = m, 0
	}
	st.perMin++
	if s.RateMin > 0 && st.perMin > s.RateMin && t.Sub(st.rateHit) >= time.Minute {
		st.rateHit = t
		s.add(st, t, "rate", "слишком часто: больше "+itoa(s.RateMin)+" запросов в минуту", s.W.Rate)
	}
	if ev.Status == 404 {
		if t.Sub(st.win404) > 10*time.Minute {
			st.win404, st.n404 = t, 0
		}
		st.n404++
		if s.Max404 > 0 && st.n404 == s.Max404 {
			s.add(st, t, "404", "много 404 подряд", s.W.Many404)
		}
	}
}

// scannerHit — найденный шаблон или "". Для точечных файлов (/.env, /.git)
// не важен ответ сервера; для остальных — только 4xx, чтобы живой
// phpMyAdmin своего сайта не копил счёт. v0.7: шаблон «=/путь» — точное
// совпадение пути без query (так приходят принятые предложения опыта:
// «/old» не должен ловить «/older-posts»). v0.8.3: все шаблоны ищутся только
// в пути (поиск по сайту «/search?q=/.env» — не атака), %2e и подобное
// раскодируется.
func (s *Scorer) scannerHit(path string, status int) string {
	bare := path
	if i := strings.IndexAny(bare, "?#"); i >= 0 {
		bare = bare[:i]
	}
	if u, err := url.PathUnescape(bare); err == nil {
		bare = u
	}
	bare = strings.ToLower(bare)
	for _, p := range s.Scanner {
		if strings.HasPrefix(p, "=") {
			if bare == strings.ToLower(p[1:]) && (strings.HasPrefix(p, "=/.") || status >= 400) {
				return p[1:]
			}
			continue
		}
		if strings.Contains(bare, strings.ToLower(p)) {
			if strings.HasPrefix(p, "/.") || status >= 400 {
				return p
			}
		}
	}
	return ""
}

// Covers — v0.7: путь уже ловится правилами (при ответе 404).
func (s *Scorer) Covers(path string) bool { return s.scannerHit(path, 404) != "" }

// FakeBot — назвался поисковиком, DNS не сошёлся.
func (s *Scorer) FakeBot(ip netip.Addr, t time.Time, name, host string) *State {
	st := s.state(ip, t)
	st.BotOK = bots.Fake
	txt := "назвался " + name + ", rDNS не сошёлся"
	if host != "" {
		txt += " (" + host + ")"
	}
	s.add(st, t, "fake_bot", txt, s.W.FakeBot)
	return st
}

// Attacked — v0.8.3: у адреса есть атакующая причина (перебор, фальшивый
// бот…), а не только частота, 404 или сеть хостинга. Пути сканеров не в счёт:
// настоящий поисковик попадает на них по чужим ссылкам.
func (s *Scorer) Attacked(ip netip.Addr, t time.Time) bool {
	st := s.ips[ip]
	if st == nil {
		return false
	}
	for k, a := range st.reasons {
		if k == "rate" || k == "404" || k == "dc" || k == "repeat" || k == "scan" {
			continue
		}
		if s.decay(a.points, a.at, t) > 0.5 {
			return true
		}
	}
	return false
}

// GenuineBot — поисковик подтверждён: веб-причины снимаются.
func (s *Scorer) GenuineBot(ip netip.Addr, t time.Time) {
	st := s.state(ip, t)
	st.BotOK = bots.Genuine
	delete(st.reasons, "scan") // набраны, пока шла проверка DNS
	delete(st.reasons, "rate")
	delete(st.reasons, "404")
	delete(st.reasons, "dc") // поисковики живут в облаках Google и Microsoft
	delete(st.reasons, "repeat")
}

func (s *Scorer) add(st *State, t time.Time, key, text string, pts float64) {
	if pts <= 0 {
		return
	}
	a := st.reasons[key]
	if a == nil {
		a = &acc{at: t}
		st.reasons[key] = a
	}
	a.points = s.decay(a.points, a.at, t) + pts
	a.at, a.text = t, text
	a.count++
	if !st.pastOK && s.Past != nil && key != "dc" {
		st.pastOK = true
		if st.BotOK != bots.Genuine {
			if p, txt := s.Past(st.IP, t); p > 0 {
				s.add(st, t, "repeat", txt, p)
			}
		}
	}
	if !st.geoDone && s.Geo != nil && key != "dc" {
		st.geoDone = true
		if st.BotOK != bots.Genuine {
			if org, dc := s.Geo(st.IP); dc {
				w, txt := s.W.DataCenter, "сеть хостинга: "+org
				if s.DCBoost != nil {
					if b := s.DCBoost(t); b > 1 {
						w *= b
						txt += " (осада: вес ×2)"
					}
				}
				s.add(st, t, "dc", txt, w)
			}
		}
	}
}

func (s *Scorer) decay(p float64, from, to time.Time) float64 {
	if s.HalfLife <= 0 || !to.After(from) {
		return p
	}
	return p * math.Pow(0.5, float64(to.Sub(from))/float64(s.HalfLife))
}

// Score — счёт 0–100 на момент now.
func (s *Scorer) Score(st *State, now time.Time) float64 {
	var sum float64
	for _, a := range st.reasons {
		sum += s.decay(a.points, a.at, now)
	}
	return math.Min(100, sum)
}

// SSHScore — часть счёта за SSH (v0.8.3): её не набрать через CDN.
func (s *Scorer) SSHScore(st *State, now time.Time) float64 {
	var sum float64
	for k, a := range st.reasons {
		if strings.HasPrefix(k, "ssh_") {
			sum += s.decay(a.points, a.at, now)
		}
	}
	return math.Min(100, sum)
}

// Reasons — причины по убыванию веса на момент now.
func (s *Scorer) Reasons(st *State, now time.Time) []Reason {
	out := make([]Reason, 0, len(st.reasons))
	for k, a := range st.reasons {
		p := s.decay(a.points, a.at, now)
		if p < 0.5 {
			continue
		}
		out = append(out, Reason{Key: k, Text: a.text, Points: p, Count: a.count, Last: a.at})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Points > out[j].Points })
	return out
}

// Level по счёту.
func (s *Scorer) Level(score float64) Level {
	score = math.Round(score) // на экране счёт целый — и решение по нему же
	switch {
	case score >= s.T.Ban:
		return Ban
	case score >= s.T.Limit:
		return Limit
	case score >= s.T.Watch:
		return Watch
	}
	return OK
}

// Reset обнуляет причины (после бана, чтобы следующий бан был за новое).
func (s *Scorer) Reset(ip netip.Addr) {
	if st := s.ips[ip]; st != nil {
		st.reasons = map[string]*acc{}
		// v0.8.4: вернулся после бана — прошлое и сеть хостинга в счёт заново.
		st.geoDone, st.pastOK, st.tries = false, false, nil
	}
}

// Prune выбрасывает остывшие адреса. hard — ещё и половину, когда упёрлись в
// MaxIPs (держим память в бюджете). v0.9: сначала самые спокойные, а среди
// равных — самые старые: поток одноразовых адресов не вытесняет нарушителя.
func (s *Scorer) Prune(now time.Time, hard bool) {
	for ip, st := range s.ips {
		if now.Sub(st.LastSeen) > 24*time.Hour && s.Score(st, now) < 1 {
			delete(s.ips, ip)
		}
	}
	if hard && len(s.ips) >= s.MaxIPs {
		all := make([]*State, 0, len(s.ips))
		for _, st := range s.ips {
			all = append(all, st)
		}
		sc := make(map[*State]int, len(all))
		for _, st := range all {
			sc[st] = int(s.Score(st, now) + 0.5)
		}
		sort.Slice(all, func(i, j int) bool {
			if a, b := sc[all[i]], sc[all[j]]; a != b {
				return a < b
			}
			return all[i].LastSeen.Before(all[j].LastSeen)
		})
		for _, st := range all[:len(all)/2] {
			delete(s.ips, st.IP)
		}
	}
}

// Len — адресов в памяти.
func (s *Scorer) Len() int { return len(s.ips) }

// Each обходит состояния.
func (s *Scorer) Each(f func(*State)) {
	for _, st := range s.ips {
		f(st)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
